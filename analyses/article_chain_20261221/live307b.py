"""Two ordinary readers, one local IPC connection. No controller or network."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import multiprocessing as mp
from multiprocessing.connection import wait
from pathlib import Path
import platform
from random import Random
import secrets
from statistics import median
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from worker307b import ARMS, MODES, check, executor, service

OUT = HERE/'live307b.json'
PLAN = '7e10f46f1ca59f3fd556447225f306d294908ea15a10499f5b003e21d4064f00'
DUE = 250_000_000
BLOCK = bytes(range(256))*16
ACTIONS = ('sum', 'weighted')


def pins():
    refs = {name: sha256((HERE/name).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for name in ('live307b.py', 'worker307b.py', 'PLAN307B.md')}
    check(refs['PLAN307B.md'] == PLAN)
    return refs


def plans():
    control = Random(30791)
    assignments = [0, 1]*12
    control.shuffle(assignments)
    for action in assignments:
        delay = [(0, 0), (0, 3), (3, 0), (3, 3)]
        control.shuffle(delay)
        yield action, [list(d) for d in delay], control.randrange(2)


def take(endpoint):
    check(endpoint.poll(15))
    return endpoint.recv()


def run():
    fixed = pins()
    print('pre-collection', fixed, flush=True)
    ctx = mp.get_context('spawn')
    processes, endpoints = [], []
    with tempfile.TemporaryDirectory(prefix='arith307b-') as tmp:
        path = Path(tmp)/'data'
        path.write_bytes(BLOCK)
        try:
            for fn in (executor, executor, service):
                endpoint, child = ctx.Pipe()
                args = (child, path) if fn == service else (child,)
                process = ctx.Process(target=fn, args=args)
                process.start()
                child.close()
                processes.append(process)
                endpoints.append(endpoint)
            check(all(take(p) == 'ready' for p in endpoints))
            workers, resource = endpoints[:2], endpoints[2]
            ports = [secrets.token_hex(12) for _ in workers]
            sessions, requests = [], []
            for serial, (side, waits, rank) in enumerate(plans()):
                keys = [secrets.token_hex(12) for _ in ACTIONS]
                mapping = [(ports[i], keys[i ^ side]) for i in (rank, 1-rank)]
                resource.send(mapping)
                ready = take(resource)
                sessions.append(dict(keys=keys, mapping=mapping, ready=ready))
                for i, endpoint in enumerate(workers):
                    timing = [(a if i == 0 else 3-a, b if i == 0 else 3-b) for a, b in waits]
                    endpoint.send((keys[i ^ side], ACTIONS[i ^ side], timing))
                for round_id in range(4):
                    for i in ((serial+round_id) % 2, (serial+round_id+1) % 2):
                        workers[i].send('read')
                    pending, route = workers.copy(), {}
                    while pending:
                        available = wait(pending, 10)
                        check(available)
                        for endpoint in available:
                            i = workers.index(endpoint)
                            call, key = take(endpoint)
                            accepted = time.perf_counter_ns()
                            check(call not in route)
                            route[call] = endpoint
                            pending.remove(endpoint)
                            resource.send((call, key, ports[i]))
                            requests.append(dict(call=call, accepted=accepted, endpoint=i))
                    for _ in workers:
                        call, payload = take(resource)
                        check(payload == BLOCK)
                        route.pop(call).send((call, payload))
                    check(not route and all(take(p) == 'next' for p in workers))
            # Audits are deliberately not visible during task selection.
            resource.send('audit')
            server = take(resource)
            for p in workers:
                p.send('audit')
            audits = [take(p) for p in workers]
            for p in processes:
                p.join(10)
                check(p.exitcode == 0)
            check(fixed == pins())
            return dict(pins=fixed, python=platform.python_version(), ports=ports,
                        clock=time.get_clock_info('perf_counter').implementation,
                        sessions=sessions, requests=requests, server=server, audits=audits)
        finally:
            for endpoint in endpoints:
                endpoint.close()
            for p in processes:
                p.join(2)
                if p.is_alive():
                    p.terminate()
                    p.join()


def summary(times):
    check(len(times) == 192 and min(times) > 0)
    return dict(min=min(times), max=max(times), median=median(times), p95=sorted(times)[182])


def verify(data):
    check(data['pins'] == pins() and len(data['audits']) == 2)
    ports = data['ports']
    check(len(ports) == len(set(ports)) == 2)
    audits = {}
    for i, audit in enumerate(data['audits']):
        check(len(audit) == 96)
        prev = 0
        for seq, w in enumerate(audit):
            check(w['call'] not in audits and w['action'] in ACTIONS)
            check(prev < w['begin'] < w['recv'] <= w['used'] < w['end'])
            prev = w['end']
            # Verify the consumed bytes and independently distinguish which
            # arithmetic operation used the response. No observed port/key.
            check(w['digest'] == sha256(BLOCK).hexdigest())
            expected = (16*255*256//2, sum((j+1)*(j % 256) for j in range(4096)))
            check(expected.count(w['value']) == 1)
            role = expected.index(w['value'])
            check(w['action'] == ACTIONS[role])
            audits[w['call']] = i, seq, role, w
    check(len(data['sessions']) == 24 and len(data['server']) == len(data['requests']) == 192)
    counts, clocks, timing = Counter(), defaultdict(list), defaultdict(Counter)
    used_keys, seen_calls = set(ports), set()
    prior = None
    last_end = 0
    for j, (session, (side, _, rank)) in enumerate(zip(data['sessions'], plans(), strict=True)):
        mapping, keys = session['mapping'], session['keys']
        check(mapping == [[ports[i], keys[i ^ side]] for i in (rank, 1-rank)])
        check(session['ready'] > last_end and len(keys) == len(set(keys)) == 2
              and not used_keys.intersection(keys))
        used_keys.update(keys)
        changed = prior is not None and side != prior
        counts['switches'] += changed
        prior = side
        for turn in range(4):
            seq = 4*j+turn
            group = []
            paired = defaultdict(int)
            for position in range(2):
                at = 2*seq+position
                request, srv = data['requests'][at], data['server'][at]
                call = srv['call']
                check(call == request['call'] and call not in seen_calls)
                seen_calls.add(call)
                i, ordinal, role, w = audits[call]
                check(i == request['endpoint'] and seq == ordinal and role == (i ^ side))
                truth = keys[role]
                other = keys[1-role]
                check(srv['port'] == ports[i] and srv['task'] == truth)
                check(last_end < w['begin'] < request['accepted'] <= srv['entered']
                      < srv['registered'] < srv['read_at'] < srv['done'] < w['recv'])
                check(session['ready'] < w['begin'])
                check(set(srv['choices']) == set(MODES))
                group.append((i, w, srv))
                clocks['before_read'].append(srv['read_at']-srv['registered'])
                clocks['selection'].append(srv['registered']-w['begin'])
                clocks['received'].append(w['recv']-w['begin'])
                clocks['used'].append(w['end']-w['begin'])
                for mode, choices in srv['choices'].items():
                    expected_key = (None if mode in ('no_task','lost','old_task') else
                                    other if mode in ('wrong_task','both_wrong') else truth)
                    expected_port = (None if mode in ('no_port','lost') else
                                     other if mode in ('wrong_port','both_wrong') else truth)
                    check(choices == [None, mapping[position][1], expected_key, expected_port,
                                      expected_key if expected_key == expected_port else None])
                    for arm, pred in zip(ARMS, choices, strict=True):
                        if mode == 'old_task' and j == 0:
                            continue
                        label = mode+'/'+arm
                        timely = srv['registered']-w['begin'] < DUE
                        verdict = ('late' if not timely else 'unknown' if pred is None
                                   else 'right' if pred == truth else 'wrong')
                        timing[label][verdict] += 1
                        paired[label] += int(verdict == 'right')
                        if changed:
                            timing[label]['on_switch'] += int(verdict == 'right')
            first, second = group
            check(first[0] != second[0])
            check(first[2]['registered'] <= second[2]['entered'] and
                  second[2]['registered'] < first[2]['read_at'] and
                  first[2]['done'] <= second[2]['read_at'])
            counts['first_slot_0'] += first[0] == 0
            counts['changed_completion_order'] += first[1]['end'] > second[1]['end']
            counts['overlap'] += max(x[1]['begin'] for x in group) < min(x[1]['recv'] for x in group)
            for label, good in paired.items():
                timing[label]['paired'] += int(good == 2)
            last_end = max(x[1]['end'] for x in group)
    check(not seen_calls.intersection(used_keys) and len(seen_calls) == 192)
    return dict(order=dict(counts), clocks={name:summary(ts) for name,ts in clocks.items()},
                outcomes=dict(timing))


def main():
    check(sys.argv[1:] in ([], ['--collect']))
    if sys.argv[1:]:
        check(not OUT.exists())
        data = run()
        with OUT.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n')
    print(sha256(OUT.read_bytes().replace(b'\r\n', b'\n')).hexdigest())
    report = verify(json.loads(OUT.read_bytes()))
    print(report['clocks'], report['order'])
    for k, row in report['outcomes'].items():
        if k.startswith('normal/') or k.endswith('/agree'):
            print(k, dict(row))


if __name__ == '__main__':
    main()
