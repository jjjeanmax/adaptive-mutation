"""Validate both physical journals, then replay both observers at the recorded ticks."""
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median

from . import eve_serial as s, run, serial_journal
from ..evaluate import natural, pinned, require


ROOT = Path(__file__).with_name('eve_serial_measured')
HASHES = {
    'calls': 'ffa08d678cdb1ea4ca1858e2718bdca63355da95421311b0977f14eddf3945b4',
    'journal': 'd77df9860ac1cb140b40fc323ad463709d6a8e879240718850647388e742b3c5',
    'ticks': '1d33f9979ee889cea2cd594a139308bdb036b34143233c9c3be42d28d98f35b7',
}


def load(root=ROOT):
    return [[run.parse(line) for line in pinned(root / (name+'.jsonl'), digest).splitlines()]
            for name, digest in HASHES.items()]


def summary(times):
    return dict(n=len(times), min_ns=min(times), median_ns=median(times),
                p95_nearest_rank_ns=sorted(times)[(95*len(times)-1)//100], max_ns=max(times))


def conflicts(ticks):
    """Post hoc maximum over functions of two observed singleton codes and the work pattern."""
    groups = defaultdict(Counter)
    for i, (case, a, b) in enumerate(s.schedule()):
        if case not in ('healthy', 'common'):
            continue
        for lane, target in enumerate((b, a)):
            previous, current = [ticks[6*i+lane+k]['decisions']['serial']['row'] for k in (0, 2)]
            features = (tuple(previous['phases']), tuple(current['phases']),
                        tuple(sorted(current['work_at_snapshot'].items())))
            groups[features][target] += 1
    return dict(records=sum(c.total() for c in groups.values()), patterns=len(groups),
                mixed=sum(len(c) > 1 for c in groups.values()),
                mixed_records=sum(c.total() for c in groups.values() if len(c) > 1),
                maximum_fit=sum(max(c.values()) for c in groups.values()))


def score(calls, journal, ticks):
    totals = serial_journal.verify(calls, journal)
    plan = s.schedule()
    require(totals['sessions'] == len(plan) and len(ticks) == len(plan)*6, 'incomplete schedule')
    counters = defaultdict(lambda: Counter(correct=0, wrong=0, unresolved=0, covered=0, timely=0, both_timely=0))
    times = defaultdict(list)
    previous = 0
    overlap = 0
    domain = ticks[0]['decisions']['serial']['row']['binding'][4]
    require(domain.startswith(('QPC/', 'CLOCK_MONOTONIC/')), 'missing clock')
    for i, (condition, first, second) in enumerate(plan):
        chunk = calls[i*22:(i+1)*22]
        sid = chunk[0]['request']['session']
        keys = [('fixture', sid, 'one', 'pages', domain, chunk[j]['request']['task']) for j in range(2)]
        require(keys[0] != keys[1] and all(c['request']['session'] == sid and
                c['request']['task'] == keys[k % 2][-1] for k, c in enumerate(chunk)), 'wrong interlacing')
        pairs = [s.new_pair(key) for key in keys]
        success = {}
        for v, targets in enumerate(((first, second), (second, first)), 1):
            case = condition if v == 2 else 'healthy'
            actions = chunk[(v-1)*10:v*10]
            group = ticks[i*6+(v-1)*2:i*6+(v-1)*2+v*2]
            left = actions[1]['arrived_ns']
            for j in range(2):
                at = group[j]['installed_ns']
                require(natural(at) and left <= at <= actions[2]['sent_ns'], 'invalid context availability')
                left = s.install(pairs[j], actions[j], targets[j], case, lambda: at)
            for step in range(v):
                for j, key in enumerate(keys):
                    entry = group[step*2+j]
                    tick, available = entry['tick_ns'], entry['evidence_ns']
                    before = max(previous, actions[3+step*2]['arrived_ns'])
                    require(set(entry) == {'plan', 'index', 'lane', 'version', 'step', 'installed_ns',
                                           'evidence_ns', 'tick_ns', 'decisions'} and entry['plan'] == s.PLAN
                            and all(natural(entry[k]) and entry[k] == num for k, num in (
                                ('index', i), ('lane', j), ('version', v), ('step', step),
                                ('installed_ns', group[j]['installed_ns'])))
                            and natural(tick) and before < tick, 'tick outside its block')
                    if case != 'lost' and step == int(case == 'delayed'):
                        neighbor = actions[3-j] if case == 'neighbor' else None
                        require(natural(available) and before <= available < tick, 'out of prefix')
                        s.feed(pairs[j]['serial'], s.current(key, actions[2+j], substitute=neighbor), available)
                    else:
                        require(available is None, 'unexpected delivery')
                    arms = entry['decisions']
                    require(arms.keys() == s.ARMS.keys(), 'missing observer')
                    previous = tick
                    name = 'initial' if v == 1 else f'{case}/{step}'
                    if v == 2 and step == 0:
                        overlap += int(tick < chunk[j]['sent_ns']+s.TTL)
                    for arm in (('serial', 'baseline') if (i+j+step) % 2 else ('baseline', 'serial')):
                        data = arms[arm]
                        issued, received = data['issued_ns'], data['received_ns']
                        require(data.keys() == {'row', 'issued_ns', 'received_ns'} and natural(issued)
                                and natural(received) and previous <= issued <= received
                                < actions[4+2*step]['sent_ns'], 'delivery outside its window')
                        previous = received
                        row = pairs[j][arm].decide(tick)
                        require(run.encode(row) == run.encode(data['row']), 'prediction did not reproduce')
                        elapsed = received-actions[j]['sent_ns']
                        times[name, arm].append(elapsed)
                        phases = row['phases']
                        hit = phases == [targets[j]]
                        timely = hit and elapsed <= s.BUDGET and received < row['valid_until_ns']
                        if v == 1:
                            success[j, arm] = timely
                        stats = counters[name, arm]
                        stats['correct' if hit else 'wrong' if len(phases) == 1 else 'unresolved'] += 1
                        stats['covered'] += int(targets[j] in phases)
                        stats['timely'] += int(timely)
                        if v == 2:
                            stats['both_timely'] += int(timely and success[j, arm])
    groups = {name: {arm: dict(counters[name, arm], delay=summary(times[name, arm])) for arm in s.ARMS}
              for name, _ in counters}
    return dict(plan=s.PLAN, primary_files=HASHES, totals=dict(totals, ticks=len(ticks),
                decisions=len(ticks)*2, overlapping=overlap), groups=groups,
                exploratory_conflicts=conflicts(ticks), independently_labelled_attack_phases=0)


if __name__ == '__main__':
    print(json.dumps(score(*load()), sort_keys=True, indent=2))
