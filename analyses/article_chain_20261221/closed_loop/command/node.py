"""Only dummy jobs and randomly identified recipients on enrolled guests."""
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import sys
from time import perf_counter_ns as now
sys.path.insert(0, str(Path(__file__).resolve().parent))
from design_cmd import grants, workload, dispatch, slots, N
from executor import Queue
from effects import Sink, encode
from fixture import check


def serve(role, stream, send):
    api = None
    if role in ('source', 'recorder'):
        seed = secrets.randbits(128)
        records = list((grants if role == 'source' else workload)(seed))
        raw = encode(dict(seed=seed)) + b''.join(map(encode, records))
        with open('commitment.jsonl', 'xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        send(dict(plan=sha256(raw).hexdigest()))
    if role == 'recorder':
        api = Sink('effects.sqlite')
    if role == 'service':
        api = Queue('execution.sqlite')
    sequence = {'source': ['order'], 'service': ['start','finish'],
                'recorder': ['launch','reserve','accept','deliver']}[role]
    seen = set()
    index = step = 0
    try:
        for msg in stream:
            ticket, kind = msg['ticket'], msg['kind']
            check(ticket not in seen and index < N and sequence[step] == kind)
            seen.add(ticket)
            if role == 'source':
                ans = records[index]
                scope = ans['identity']
            else:
                if not step:
                    scope = msg['identity']
                check(scope == msg['identity'])
                if kind == 'start':
                    ans = api.start(scope, **msg['job'])
                elif kind == 'finish':
                    ans = api.finish(scope)
                elif kind == 'launch':
                    grant, program = msg['grant'], records[index]
                    check(grant['identity'] == scope)
                    ans = dispatch(grant, program)
                elif kind == 'reserve':
                    ans = api.open_job(scope, grant['box'], slots(grant, program, False))
                elif kind == 'accept':
                    ans = api.seal(scope, msg['frame'])
                elif kind == 'deliver':
                    ans = api.commit(scope, msg['digest'], slots(grant, program, True))
            send(dict(identity=scope, ticket=ticket, kind=kind, stamp=now(), answer=ans))
            step += 1
            if step == len(sequence):
                step = 0
                index += 1
        check(index == N and step == 0)
    finally:
        if api:
            api.close()


if __name__ == '__main__':
    role = sys.argv[1]
    check(role in ('source','service','recorder'))
    with open(role+'.jsonl','xb') as journal:
        def reply(row):
            raw = encode(row)
            journal.write(raw)
            journal.flush()
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
        serve(role, map(json.loads, sys.stdin.buffer), reply)
        os.fsync(journal.fileno())
