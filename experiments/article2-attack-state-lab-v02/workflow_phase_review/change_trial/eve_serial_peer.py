"""Local fixture service owning two sequential three-part operations per task."""
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from uuid import uuid4


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FIELDS = {'op', 'session', 'task', 'nonce'}
MAX_LINE = 1024
PAGES = Path('pages')
NAMES = ('part0', 'part1', 'part2')
CONTENT = bytes(range(192))


def require(ok):
    if not ok:
        raise ValueError('invalid serial peer request or fixture')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def requests():
    seen = set()
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.get('op') in ('begin','current','read','deliver','close','probe','inspect','use'))
        if req['op'] == 'begin':
            require(req.keys() == FIELDS | {'resource'} and req['resource'] in ('directory', 'file'))
        elif req['op']=='use':
            require(req.keys()==FIELDS | {'expected_token','expected_version','expected_resource','eligible','digest'})
            require(type(req['expected_version']) is int and req['expected_version'] in (1,2))
            require(req['expected_resource'] in ('directory','file') and type(req['eligible']) is bool)
            require(isinstance(req['expected_token'],str) and UUID4.fullmatch(req['expected_token']))
            require(isinstance(req['digest'],str) and re.fullmatch('[a-f0-9]{64}',req['digest']))
        else:
            require(req.keys() == FIELDS)
        require(all(isinstance(req[k], str) and UUID4.fullmatch(req[k]) for k in ('session', 'task', 'nonce')))
        require(req['nonce'] not in seen)
        seen.add(req['nonce'])
        yield req


def read_next(resource, index, page):
    if resource == 'directory':
        names = sorted(p.name for p in PAGES.iterdir())
        require(tuple(names) == NAMES)
        return names[index].encode('ascii')
    offset = 64 * index
    page.seek(offset)
    data = page.read(64)
    require(data == CONTENT[offset:offset + 64])
    return data


def admit(req,state):
    """Local diagnostic event only, serialized with the actual read completions."""
    return (req['eligible'] is True and state['parts']<3
            and req['expected_token']==state['operation'] and req['expected_version']==state['version']
            and req['expected_resource']==state['resource'])


def serve():
    PAGES.mkdir(mode=0o700)
    tasks = {}
    closed = set()
    issued = set()
    with Path('journal.jsonl').open('xb') as journal, (PAGES / NAMES[0]).open('x+b', buffering=0) as page:
        require(page.write(CONTENT) == len(CONTENT))
        for name in NAMES[1:]:
            with (PAGES / name).open('xb') as f:
                f.write(CONTENT)
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task']
            require(key not in closed)
            op = req['op']
            state = tasks.get(key)
            if op == 'close':
                require(state is not None and state['version'] == 2 and state['parts'] == 3)
                del tasks[key]
                closed.add(key)
            else:
                if op == 'begin':
                    require(state is None or (state['version'] == 1 and state['parts'] == 3))
                    token = uuid4().hex
                    require(token not in issued)
                    issued.add(token)
                    state = dict(resource=req['resource'], operation=token,
                                 version=1 if state is None else 2, parts=0)
                    tasks[key] = state
                else:
                    require(state is not None and (state['parts'] < 3 or op in ('probe','inspect','use')))
                    if op == 'use':
                        req['admitted'] = admit(req,state)
                    if op in ('read', 'deliver'):
                        data = read_next(state['resource'], state['parts'], page)
                        state['parts'] += 1
                        req['sha256'] = hashlib.sha256(data).hexdigest()
                        if op == 'deliver':
                            req['data'] = data.hex()
                req.update(state)
            req.update(local_ns=time.monotonic_ns(), seq=seq)
            wire = (json.dumps(req, separators=(',', ':')) + '\n').encode('ascii')
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
        require(not tasks)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
