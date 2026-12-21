"""Independent resource mandates for two tasks and two successive versions per session."""
import json
from pathlib import Path
import re
import secrets
import sys
import time
from uuid import uuid4


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FIELDS = {'op', 'session', 'task', 'nonce', 'version'}
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid mandate request or incomplete session')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.get('op') in ('issue', 'lookup'))
        fields = FIELDS if req['op'] == 'issue' else FIELDS | {'ticket', 'operation'}
        require(req.keys() == fields and type(req['version']) is int and req['version'] in (1, 2))
        require(all(isinstance(req[k], str) and UUID4.fullmatch(req[k]) for k in fields - {'op', 'version'}))
        yield req


def serve():
    sessions = {}
    seen = set()

    def register(value):
        require(value not in seen)
        seen.add(value)

    with Path('journal.jsonl').open('xb') as journal:
        for seq, req in enumerate(requests(), 1):
            session, task, version = req['session'], req['task'], req['version']
            register(req['nonce'])
            if req['op'] == 'issue' and version == 1:
                if session not in sessions:
                    register(session)
                    sessions[session] = {}
                require(len(sessions[session]) < 2)
                register(task)
                sessions[session][task] = []
            require(session in sessions and task in sessions[session])
            history = sessions[session][task]
            if req['op'] == 'issue':
                # Each version starts with an independent grant before any operation ID is known.
                require(len(history) == 2 * (version - 1))
                ticket = uuid4().hex
                register(ticket)
                scope = secrets.choice(('directory', 'file'))
            else:
                require(len(history) == 2 * version - 1)
                grant = history[-1]
                ticket = grant['ticket']
                require(req['ticket'] == ticket)
                register(req['operation'])
                scope = grant['scope']
            record = dict(req, ticket=ticket, scope=scope, local_ns=time.monotonic_ns(), seq=seq)
            history.append(record)
            wire = (json.dumps(record, separators=(',', ':')) + '\n').encode('ascii')
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
        require(sessions and all(len(tasks) == 2 and all(len(h) == 4 for h in tasks.values())
                                 for tasks in sessions.values()))


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
