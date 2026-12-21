"""Standalone guest. Handle synthetic service records locally, without assignment labels."""
import json
import os
from pathlib import Path
import re
import sys
import time


IDS = ('session', 'task', 'operation', 'nonce')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic service trial')


def identifier(value):
    return type(value) is str and UUID4.fullmatch(value)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        msg = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(type(msg) is dict and msg.keys() == FIELDS)
        require(all(identifier(msg[k]) for k in IDS))
        require(type(msg['version']) is int and msg['version'] in (1, 2))
        yield msg


def record(journal, reply, seq):
    response = encode(dict(reply, seq=seq, local_ns=time.monotonic_ns()))
    journal.write(response)
    journal.flush()
    sys.stdout.buffer.write(response)
    sys.stdout.buffer.flush()


FIELDS = {*IDS, 'version', 'request'}
REQUEST = {'id', 'src', 'dst', 'fields', 'channel'}


def respond(msg, used, sessions, channels):
    req = msg['request']
    require(type(req) is dict and req.keys() == REQUEST)
    require(identifier(req['id']) and req['dst'] == 'store')
    require(req['fields'] in (['items'], ['access'], ['channel']))
    field = req['fields'][0]
    require(req['src'] == ('rim' if field == 'items' else 'inside'))
    require(identifier(req['channel']) if field == 'channel' else req['channel'] is None)

    session, task = msg['session'], msg['task']
    if session not in sessions:
        require(session not in used and len(sessions) < 1296)
        sessions[session] = {}
        used.add(session)
    latest = sessions[session]
    if task not in latest:
        require(task not in used and len(latest) < 2 and msg['version'] == 1)
        used.add(task)
    else:
        require(msg['version'] == latest[task]['version'] + 1)
    for value in (msg['operation'], msg['nonce'], req['id'], req['channel']):
        if value is not None:
            require(value not in used)
            used.add(value)

    result = dict(id=req['id'], src=req['src'], dst=req['dst'], items=None, access=None, channel=None)
    if field == 'items':
        result['items'] = ['entry-a', 'entry-b']
    elif field == 'access':
        result['access'] = int(req['id'][-1], 16) % 2 == 0
    else:
        # Keep a process-local logical channel until EOF. No external I/O.
        channels[req['channel']] = (session, task, msg['version'], msg['operation'], req['id'])
        result['channel'] = req['channel']
    # Keep the actual result available for this task until superseded or EOF.
    latest[task] = dict(msg, result=result)
    return latest[task]


def serve():
    os.umask(0o077)
    used, sessions, channels = set(), {}, {}
    with Path('journal.jsonl').open('xb') as journal:
        for seq, msg in enumerate(requests(), 1):
            record(journal, respond(msg, used, sessions, channels), seq)
        require(len(sessions) == 1296 and all(
            len(tasks) == 2 and all(row['version'] == 2 for row in tasks.values())
            for tasks in sessions.values()))


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
