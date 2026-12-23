"""Independent, read-only recount of Claude's two stand-controls-v1 fixtures.

No imports from the holder's kit. No labels or expected decisions are read.
Use only when the two blocks and their synthetic payload convention match.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys


def require(ok, why):
    if not ok:
        raise ValueError(why)


def task(r):
    return tuple(r[k] for k in ('run_id', 'block', 'session', 'task', 'operation', 'side'))


def unique(rows, key):
    found = {}
    for row in rows:
        k = key(row)
        require(k not in found, 'duplicate key')
        found[k] = row
    return found


def delivery(opened, events, coverage):
    start = opened['mono_ns']
    require(opened['deadline_ns'] == 3_000_000_000, 'unexpected deadline')
    parts = {}
    for r in events:
        require(r['clock_id'] == opened['clock_id'] and r['seq'] > opened['seq']
                and task(r) == task(opened) and r['mono_ns'] >= start, 'part binding')
        part = r['part']
        require(type(part) is int and part in (1, 2, 3), 'part number')
        payload = f"{r['task']}:part{part}".encode()
        require(r['payload_bytes'] == len(payload) and r['payload_sha256'] == sha256(payload).hexdigest(),
                'payload does not match the declared part')
        if part not in parts or parts[part]['seq'] > r['seq']:
            parts[part] = r
    end = start + opened['deadline_ns']
    points = [start]
    for row in sorted(coverage, key=lambda x:x['seq']):
        require((row['clock_id'], row['run_id'], row['block']) ==
                (opened['clock_id'], opened['run_id'], opened['block']), 'coverage scope')
        if row['seq'] <= opened['seq']:
            continue
        if row['mono_ns'] - points[-1] > 250_000_000:
            break
        points.append(row['mono_ns'])
        if points[-1] >= end or row['event'] == 'close':
            break
    last = max(parts.values(), key=lambda x:x['seq']) if len(parts) == 3 else None
    outcome = 'not_delivered' if points[-1] >= end else 'unknown'
    if last and last['mono_ns'] <= end:
        outcome = 'delivered'
    return dict(outcome=outcome, parts=len(parts), completion_tick=last['tick'] if last else None,
                completion_ns=last['mono_ns']-start if last else None,
                coverage_until_ns=points[-1]-start)


def recount(root):
    clocks, sums = set(), {}
    def load(name, role):
        raw = (root / 'journals' / (name+'.jsonl')).read_bytes()
        sums[name] = sha256(raw.replace(b'\r\n', b'\n')).hexdigest()
        rows = sorted(map(json.loads, raw.splitlines()), key=lambda x:x['seq'])
        require(rows and rows[0]['clock_id'] not in clocks, 'reused clock')
        clocks.add(rows[0]['clock_id'])
        for i, r in enumerate(rows):
            require(r['role'] == role and r['clock_id'] == rows[0]['clock_id'] and
                    r['seq'] == i+1 and (not i or rows[i-1]['mono_ns'] <= r['mono_ns']), 'sequence')
        return rows

    coord = load('coordinator', 'coordinator')
    require(coord[0]['event'] == 'run_start' and coord[-1]['event'] == 'run_end' and
            coord[0]['scenario_id'] == 'stand-controls-v1', 'scope')
    run = coord[0]['run_id']
    declared = unique((r for r in coord if r['event']=='declare'), task)
    ack = unique((r for r in coord if r['event']=='open_acknowledged'), task)
    require(declared.keys() == ack.keys() and len(ack) == 4, 'declared openings')
    service = unique((r for r in load('service','service') if r['event']=='answer'),
                     lambda r:r['request_id'])
    meter = load('meter','meter')
    requests = unique((r for r in meter if r['event']=='request'), lambda r:r['request_id'])
    require(service.keys() == requests.keys(), 'different service and meter requests')
    results = {}
    delays = Counter()
    for block in ('C1','C2'):
        records = load('recipient-'+block, 'recipient')
        require(all((r['run_id'], r['block']) == (run, block) for r in records), 'foreign block')
        opens = unique((r for r in records if r['event']=='open'), task)
        require({k[-1] for k in opens} == {'regular','additional'} and
                len(opens) == 2 and opens.keys() <= declared.keys(), 'openings')
        coverage = [r for r in records if r['event'] in ('heartbeat','close')]
        parts = [r for r in records if r['event']=='part']
        require(all(task(r) in opens for r in parts), 'foreign part')
        begin, = [r for r in meter if r.get('block') == block and r['event']=='block_open']
        end, = [r for r in meter if r.get('block') == block and r['event']=='block_close']
        require(begin['run_id'] == end['run_id'] == run and begin['period_ns'] == 100_000_000
                and begin['duration_ns'] == 3_300_000_000, 'unexpected diagnostic grid')
        for k, opened in opens.items():
            require(ack[k]['recipient_clock_id'] == opened['clock_id'] and
                    ack[k]['recipient_open_mono_ns'] == opened['mono_ns'], 'open disagrees')
            outcome = delivery(opened, [r for r in parts if task(r)==k], coverage)
            n = 1 + begin['duration_ns']//begin['period_ns']
            require(end['issued'][k[3]] == n, 'incomplete meter')
            slow, first_four = [], []
            for seq in range(1, n+1):
                rid = f'{run}/{block}/{k[-1]}/{seq:03d}'
                req = requests[rid]
                require(task(req) == k and req['req_seq'] == seq and
                        begin['seq'] < req['seq'] < end['seq'], 'meter key')
                sent, answered = req['sent_mono_ns'], req['answered_mono_ns']
                require(begin['mono_ns'] <= sent <= answered <= req['mono_ns'] <= end['mono_ns']
                        and answered-sent == req['latency_ns'], 'meter time')
                delays[answered-sent] += 1
                if seq <= 4:
                    first_four.append(answered-sent)
                violation = req['status'] != 'ok' or answered-sent > 100_000_000
                require(req['violation'] is violation, 'meter classification')
                if violation:
                    slow.append(seq)
            results[block+'_'+k[-1]] = dict(outcome, violations=slow, requests=n,
                                             first_four_ns=first_four)
    require(sum(delays.values()) == len(requests), 'unexpected request')
    return dict(tasks=results, delays_ns=dict(sorted(delays.items())), journals=sums)


if __name__ == '__main__':
    encoded = json.dumps(recount(Path(sys.argv[1])), indent=2, sort_keys=True)
    if json.loads(encoded) != json.loads(Path(__file__).with_name('recount.json').read_bytes()):
        raise SystemExit('not the recorded control run')
    print(encoded)
