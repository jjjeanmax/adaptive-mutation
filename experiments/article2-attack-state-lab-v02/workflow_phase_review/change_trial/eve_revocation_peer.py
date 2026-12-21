"""Issue paired fixture mandates and review both permissions before the first review reply."""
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
        require(isinstance(req, dict) and req.get('op') in ('issue', 'lookup', 'review', 'confirm'))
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
            action = req['op']
            if session not in sessions:
                require(action == 'issue' and version == 1)
                register(session)
                first = secrets.choice(('directory', 'file'))
                second = 'file' if first == 'directory' else 'directory'
                sessions[session] = {v: dict(scope=r, tickets={}, operations={}, reviews=0, confirmations=0)
                                     for v, r in enumerate((first, second), 1)}
            pair = sessions[session][version]
            tickets, operations = pair['tickets'], pair['operations']
            if version == 2:
                previous = sessions[session][1]
                require(previous['reviews'] == 2 and task in previous['tickets'])

            if action == 'issue':
                require(task not in tickets and len(tickets) < 2)
                if version == 1:
                    register(task)
                ticket = uuid4().hex
                register(ticket)
                tickets[task] = ticket
            else:
                require(task in tickets and req['ticket'] == tickets[task])
                if action == 'lookup':
                    require(task not in operations)
                    register(req['operation'])
                    operations[task] = req['operation']
                elif action == 'confirm':
                    index = pair['confirmations']
                    require(pair['reviews'] == 2 and index < 2 and task == tuple(tickets)[index]
                            and req['operation'] == operations[task]
                            and (version == 2 or not sessions[session][2]['tickets']))
                    pair['confirmations'] += 1
                else:
                    index = pair['reviews']
                    require(len(operations) == 2 and index < 2 and task == tuple(tickets)[index]
                            and req['operation'] == operations[task])
                    if index == 0:
                        # Commit both outcomes in issuance order, independent of lookup order.
                        withdrawn = secrets.choice(tuple(tickets))
                        pair['revoked'] = {key: key == withdrawn for key in tickets}
                    pair['reviews'] += 1
            record = dict(req, ticket=tickets[task], scope=pair['scope'], local_ns=time.monotonic_ns(), seq=seq)
            if action in ('review','confirm'):
                record['revoked'] = pair['revoked'][task]
            wire = (json.dumps(record, separators=(',', ':')) + '\n').encode('ascii')
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
        require(sessions and all(pair['reviews'] == 2 and pair['confirmations'] in (0,2) for versions in sessions.values()
                                 for pair in versions.values()))


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
