"""Recount the live series without importing either estimator, collector or primary scorer."""
import gzip
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent
PERIOD = 15_000_000
LIMIT = 18_000_000
CODES = ('A', 'B')
MODES = ('q2', 'q3')
MATRIX = {(0, 0):'TN', (0, 1):'FP', (1, 0):'FN', (1, 1):'TP'}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lineage_at(reads, tick):
    # Work backwards from the last observable snapshot. Trace only each token
    # that is alive now, until we witness its birth or hit a break in coverage.
    before = [r for r in reads if r[4] < tick]
    if not before or tick - before[-1][3] > LIMIT:
        return (0, 0)
    occupied = set()
    for code, token, last_depth in before[-1][6]:
        for i in range(len(before)-1, 0, -1):
            current, prev = before[i], before[i-1]
            need(current[4] >= current[3], 'source after arrival')
            if (current[4] - prev[3] > LIMIT or current[4]-current[3] > LIMIT or
                    current[2] - prev[2] not in (0, 1)):
                break
            earlier = {tid: (c,depth) for c,tid,depth in prev[6]}
            if token not in earlier:
                # The fresh packet before this birth itself may have arrived stale.
                if prev[4]-prev[3] <= LIMIT and current[2] == prev[2]+1 and last_depth == 3:
                    occupied.add(code)
                break
            prev_code,prev_depth = earlier[token]
            need(prev_code == code and prev_depth >= last_depth, 'nonmonotone item depth')
            last_depth = prev_depth
    return tuple(int(c in occupied) for c in CODES)


def recount(root):
    reg = HERE/'registration.json'
    reference = json.loads((root/'result.json').read_bytes())
    need(sha(reg) == reference['registration_sha256'], 'different registration')
    for name,pin in json.loads(reg.read_bytes())['files'].items():
        need(sha(HERE/name) == pin, 'changed registered program')
    cm = defaultdict(Counter)
    whole_neg = Counter()
    false_sess = Counter()
    totals = Counter()
    delayed = Counter()
    worst = Counter()
    missed = defaultdict(Counter)
    roster = set()
    for name,pin in reference['input_sha256'].items():
        path = root/name
        need(sha(path) == pin, 'changed physical capture')
        with gzip.open(path,'rt',encoding='utf-8') as f:
            data = json.load(f)
        need(data['registration_sha256'] == sha(reg), 'unregistered capture')
        physical = {}
        for arr,actor,mode,t,emit,a,b,basis in data['events']:
            key = (actor,mode,t)
            need(key not in physical and t <= emit <= arr and mode in MODES, 'invalid output order')
            physical[key] = (a,b,basis)
            totals[mode] += 1
            delayed[mode] += int(arr-t > PERIOD)
            worst[mode] = max(worst[mode],arr-t)
        for actor, sid in enumerate(data['sid']):
            need(sid not in roster,'reused test session')
            roster.add(sid)
            inputs = [r for r in data['reads'] if r[1] == actor]
            calls = [r for r in data['calls'] if r[0] == actor and r[2] == 3]
            any_point = defaultdict(bool)
            for idx in range(1,151):
                t = idx*PERIOD
                phase = 'ordinary' if t <= 1_530_000_000 else 'restored' if t > 1_755_000_000 else 'silence'
                need(physical[actor,'q3',t][:2] == lineage_at(inputs,t),'physical Q3 point differs from direct trace')
                for ci, code in enumerate(CODES):
                    iv = [r for r in calls if r[1] == code]
                    definite = any(r[5] <= t < r[6] for r in iv)
                    possible = any(r[4] <= t < r[7] for r in iv)
                    y = 1 if definite else None if possible else 0
                    if definite and not physical[actor,'q3',t][ci]:
                        reasons = physical[actor,'q3',t][2]
                        overlapping = [r for r in iv if r[5] <= t < r[6]]
                        in_outage = all(1_530_000_000 < r[5] <= 1_755_000_000 for r in overlapping)
                        start = 'all_active_calls_started_during_silence' if in_outage else 'other'
                        missed[f'{code}/{phase}'][f'{reasons[code]}/{start}'] += 1
                    for mode in MODES:
                        z = physical[actor,mode,t][ci]
                        any_point[mode,code] |= bool(z)
                        outcome = 'unknown' if y is None else MATRIX[y,z]
                        for label in ('all',phase):
                            cm[f'{mode}/{code}/{label}'][outcome] += 1
                        if phase != 'silence':
                            cm[f'{mode}/{code}/available'][outcome] += 1
            for code in CODES:
                if not any(r[1] == code for r in calls):
                    whole_neg[code] += 1
                    for mode in MODES:
                        false_sess[mode,code] += any_point[mode,code]
        need(len(physical) == 600,'extra/missing output')
    need(dict(cm) == reference['tick_confusion'],'incorrect strata')
    by_code = reference['sessions_by_code']
    for code in CODES:
        for mode in MODES:
            need(by_code[f'{mode}/{code}']['negative'] == whole_neg[code]
                 and by_code[f'{mode}/{code}']['whole_negative_ever_positive'] == false_sess[mode,code],
                 'incorrect negative sessions')
    for mode in MODES:
        delivery = reference['local_receiver_delivery_ns'][mode]
        need((delivery['n'],delivery['max_ns'],delivery['late_over_15ms']) ==
             (totals[mode],worst[mode],delayed[mode]), 'incorrect external delivery')
    qualified = all(
        whole_neg[c] > 0 and false_sess['q3',c] == 0 < false_sess['q2',c]
        and cm[f'q3/{c}/available']['TP'] > 0
        and 10*cm[f'q3/{c}/available']['TP'] >= 9*(cm[f'q3/{c}/available']['TP']+cm[f'q3/{c}/available']['FN'])
        for c in CODES)
    return {'sessions':len(roster),'output_messages':dict(totals),'all_registered_ticks_accounted':True,
            'q3_points_and_primary_matrices_exact':True,'predeclared_primary_criterion_met':qualified,
            'post_hoc_q3_misses_by_reason_and_caller_start':dict(missed)}


if __name__ == '__main__':
    print(json.dumps(recount(HERE/'measured'),sort_keys=True))
