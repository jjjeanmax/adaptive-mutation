"""Two guest processes in one private, disposable working directory.

Run 'consumer' first and read its public plan. Run 'audit' on a separate pipe.
Query pages in commit order. Close audit before the consumer removes its DB.
"""
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time


IDENTITY = ('session', 'task', 'operation', 'version', 'part')
FIELDS = frozenset(IDENTITY)
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
TOTAL = 256 * 2 * 2 * 3
# Older Windows Python releases use a coarse timer for monotonic_ns.
# Use the monotone QPC counter there, never manufacture a later timestamp.
clock_ns = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns


def require(ok):
    if not ok:
        raise ValueError('invalid store observation')


def unique_fields(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs))
    return row


def consumer():
    """Keep the original peer and its temporary-directory lifecycle intact."""
    import runpy
    import tempfile
    require(not any(Path.cwd().glob('synthetic-follow-*')))
    tempfile.tempdir = str(Path.cwd())
    script = Path(__file__).with_name('eve_follow_peer.py')
    sys.argv = [str(script)]
    runpy.run_path(str(script), run_name='__main__')


def read_only(db_path):
    """Read the live WAL with normal SQLite locking and no write access."""
    uri = Path(db_path).resolve(strict=True).as_uri() + '?mode=ro'
    db = sqlite3.connect(uri, uri=True, isolation_level=None)
    db.execute('PRAGMA query_only=ON')
    return db


def observe(connection, seq, request):
    """Bind the committed database result to this page in a single read snapshot."""
    require(type(seq) is int and 1 <= seq <= TOTAL and type(request) is dict
            and request.keys() in (FIELDS, FIELDS | {'nonce'}))
    for k in ('session', 'task', 'operation'):
        require(type(request[k]) is str and UUID4.fullmatch(request[k]))
    require(type(request['version']) is int and request['version'] in (1, 2)
            and type(request['part']) is int and request['part'] in (1, 2, 3))
    record = connection.execute(
        'SELECT p.data, s.seq, s.query_key, s.hit, d.entry_id, o.seq, o.object_id, o.body '
        'FROM pages AS p LEFT JOIN searches AS s ON p.seq=s.seq '
        'LEFT JOIN directory AS d ON d.lookup_key=s.query_key '
        'LEFT JOIN objects AS o ON p.seq=o.seq '
        'WHERE p.seq=? AND p.session=? AND p.task=? AND p.operation=? AND p.version=? AND p.part=?',
        (seq, *(request[k] for k in IDENTITY))).fetchone()
    require(record is not None)
    page, search, query, hit, directory_id, write, oid, body = record
    require(type(page) is bytes and len(page) == 64 and (search is None) != (write is None))
    if search is not None:
        require(query == page[:4] and hit == directory_id and type(hit) is str and UUID4.fullmatch(hit))
        return dict(input_digest=sha256(query).hexdigest(), found_ids=[hit], write_id=None)
    require(body == page[12:16] and type(oid) is str and UUID4.fullmatch(oid))
    return dict(input_digest=sha256(body).hexdigest(), found_ids=None, write_id=oid)


def audit():
    folders = list(Path.cwd().glob('synthetic-follow-*'))
    require(len(folders) == 1 and folders[0].is_dir() and not folders[0].is_symlink())
    path = folders[0] / 'follow.sqlite3'
    require(path.is_file() and not path.is_symlink())
    seen = set()
    seq, previous = 0, -1
    with closing(read_only(path)) as db, Path('audit.jsonl').open('xb') as journal:
        while line := sys.stdin.buffer.readline(1025):
            require(len(line) <= 1024 and line.endswith(b'\n'))
            request = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
            require(type(request) is dict and request.keys() == FIELDS | {'nonce'})
            nonce = request['nonce']
            require(type(nonce) is str and UUID4.fullmatch(nonce) and nonce not in seen
                    and nonce not in (request['operation'], request['session'], request['task']))
            seen.add(nonce)
            seq += 1
            result = observe(db, seq, request)
            stamp = clock_ns()
            require(stamp > previous)
            previous = stamp
            reply = dict(request, seq=seq, local_ns=stamp, **result)
            payload = (json.dumps(reply, separators=(',', ':')) + '\n').encode('ascii')
            journal.write(payload)
            journal.flush()
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        require(seq == TOTAL and db.execute('SELECT COUNT(*) FROM pages').fetchone() == (seq,))
        os.fsync(journal.fileno())


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) != 2 or sys.argv[1] not in ('consumer', 'audit'):
        raise SystemExit(2)
    try:
        if sys.argv[1] == 'consumer':
            consumer()
        else:
            audit()
    except (ValueError, sqlite3.Error, OSError, RecursionError):
        raise SystemExit(1) from None
