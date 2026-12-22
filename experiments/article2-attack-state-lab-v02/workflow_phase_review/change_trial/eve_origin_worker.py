"""Local synthetic dispatcher and one isolated Python child per operation."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import uuid4


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
COMMON = {'op', 'nonce', 'session', 'task', 'version'}
LAUNCH = COMMON | {'root', 'job'}
PAGE = COMMON | {'operation', 'part', 'data'}
COORD = ('session', 'task', 'version')
MAX_LINE = 1024
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic worker exchange')


def unique_fields(pairs):
    record = dict(pairs)
    require(len(record) == len(pairs))
    return record


def is_id(value):
    return type(value) is str and UUID4.fullmatch(value) is not None


def read(stream):
    line = stream.readline(MAX_LINE + 1)
    if not line:
        return None
    require(len(line) <= MAX_LINE and line.endswith(b'\n'))
    record = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
    require(type(record) is dict)
    return record


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def send(stream, row):
    stream.write(encode(row))
    stream.flush()


def validate(request):
    op = request.get('op')
    require(op in ('launch', 'page') and request.keys() == (LAUNCH if op == 'launch' else PAGE))
    require(type(request['version']) is int and request['version'] in (1, 2))
    ids = [request[k] for k in request.keys() - {'op', 'version', 'part', 'data'}]
    require(all(map(is_id, ids)) and len(set(ids)) == len(ids))
    if op == 'page':
        part = request['part']
        require(type(part) is int and part in (1, 2, 3))
        require(request['data'] == bytes(range(64 * (part - 1), 64 * part)).hex())


def worker():
    """The parent never supplies a process tag or repeats launch metadata on a page."""
    incoming, outgoing = sys.stdin.buffer, sys.stdout.buffer
    start = read(incoming)
    require(start is not None and start.get('op') == 'launch')
    validate(start)
    identity = dict(root=start['root'], job=start['job'], process=uuid4().hex)
    send(outgoing, dict(start, process=identity['process']))
    nonces = {start['nonce']}
    operation = None
    for part in (1, 2, 3):
        page = read(incoming)
        require(page is not None and page.get('op') == 'page')
        validate(page)
        require(page['part'] == part and all(page[k] == start[k] for k in COORD)
                and page['nonce'] not in nonces)
        nonces.add(page['nonce'])
        if part == 1:
            operation = page['operation']
        require(page['operation'] == operation)
        digest = sha256(bytes.fromhex(page.pop('data'))).hexdigest()
        send(outgoing, dict(page, sha256=digest, **identity))


def spawn():
    # No shell, user-supplied path, label or identifier on the command line.
    command = [sys.executable, '-I', '-B', '-u', str(Path(__file__).resolve()), 'worker']
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, close_fds=True)


def dispatch(journal):
    used = set()
    versions, active = {}, {}
    seq, previous = 0, -1

    def reserve(value):
        require(is_id(value) and value not in used)
        used.add(value)

    try:
        while True:
            request = read(sys.stdin.buffer)
            if request is None:
                break
            validate(request)
            reserve(request['nonce'])
            session, task, version = (request[k] for k in COORD)
            key = session, task
            if request['op'] == 'launch':
                require(version == versions.get(key, 0) + 1 and key not in active
                        and sum(k[0] == session for k in active) < 2)
                reserve(request['root'])
                reserve(request['job'])
                child = spawn()
                state = active[key] = dict(child=child, start=request, part=0)
                send(child.stdin, request)
                answer = read(child.stdout)
                require(answer is not None and answer == dict(request, process=answer.get('process')))
                reserve(answer['process'])
                state['process'] = answer['process']
            else:
                require(key in active)
                state = active[key]
                child, start = state['child'], state['start']
                require(start['version'] == version and request['part'] == state['part'] + 1)
                if request['part'] == 1:
                    reserve(request['operation'])
                    state['operation'] = request['operation']
                require(request['operation'] == state['operation'])
                send(child.stdin, request)
                answer = read(child.stdout)
                echo = {k: v for k, v in request.items() if k != 'data'}
                require(answer == dict(echo, process=state['process'], root=start['root'], job=start['job'],
                                       sha256=sha256(bytes.fromhex(request['data'])).hexdigest()))
                state['part'] += 1
                if state['part'] == 3:
                    child.stdin.close()
                    require(child.wait(timeout=10) == 0 and not child.stdout.read(1))
                    child.stdout.close()
                    del active[key]
                    versions[key] = version
            seq += 1
            stamp = CLOCK()
            require(stamp > previous)
            previous = stamp
            response = encode(dict(answer, seq=seq, local_ns=stamp))
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
        require(versions and not active)
        os.fsync(journal.fileno())
    finally:
        for state in active.values():
            child = state['child']
            # A rejected request leaves the worker blocked on its next page.
            # Deliver EOF first. Terminating a Windows launcher immediately
            # can leave its subprocess holding the working directory.
            try:
                child.stdin.close()
            except BrokenPipeError:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if len(sys.argv) == 1:
            with Path('journal.jsonl').open('xb') as journal:
                dispatch(journal)
        elif sys.argv[1:] == ['worker']:
            worker()
        else:
            raise SystemExit(2)
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError):
        raise SystemExit(1) from None
