"""Paired live decisions plus an offline double-loss control on the same initial prefix."""
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys

from . import eve_revocation as v, revocation_journal, run
from .eve_serial_score import summary
from ..evaluate import natural, pinned, require
from ..relation import PHASES

ROOT = Path(__file__).with_name('eve_revocation_measured')
HASHES = {
    'calls': '49e54cde21a402fb9ea2e3a0edcaab7322198f3fdbe36c7fd81120e0b3ffcc4c',
    'journal': '6ea048c729a1f55723b8ab3be6f38a1258279f5c08191b70e131ea43eb3888b6',
    'grants': '2d141d76c4f1c7fb3ba32fee3d297db6c07420568bd6db0a67133cd0e9b02af8',
    'mandates': 'b77bbeb85b988e09f385fd7b974d5db19cfc0afa834d9fad350bb3dc3564aca9',
    'ticks': '2cce89995cfbb27f83d767fefd2d80141c8c38caef33f2b544a39190b0cb15fd',
}


def load(root=ROOT):
    return [[run.parse(line) for line in pinned(root / (name+'.jsonl'), digest).splitlines()]
            for name, digest in HASHES.items()]


def score(calls, journal, grants, mandates, ticks):
    totals = revocation_journal.verify(calls, journal, grants, mandates)
    require(len(ticks) == 3*totals['operations'] and totals['sessions'] == len(list(v.schedule())),
            'incomplete trial')
    domain = ticks[0]['decisions']['original']['binding'][4]
    require(domain.startswith(('QPC/', 'CLOCK_MONOTONIC/')), 'missing clock')
    groups = defaultdict(Counter)
    intervals = defaultdict(list)
    loss = defaultdict(Counter)
    for i, case in enumerate(v.schedule()):
        c, g = 22*i, 12*i
        keys = [('fixture', row['session'], 'one', 'pages', domain, row['task']) for row in journal[c:c+2]]
        pairs = [v.pair(key) for key in keys]
        silent = [v.pair(key) for key in keys]
        for version in (1, 2):
            start, issue, t = c+10*(version-1), g+6*(version-1), i*12+6*(version-1)
            previous = grants[issue+3]['arrived_ns']
            for lane, key in enumerate(keys):
                installed = ticks[t+lane]['installed_ns']
                require(natural(installed) and previous <= installed, 'premature context')
                for pair in (pairs[lane],silent[lane]):
                    v.install(pair, key, grants[issue+lane], calls[start+lane], calls[start+2+lane],
                              grants[issue+2+lane], lambda: installed)
                previous = installed
            for step in (0,1,2):
                counts = groups[case+'_'+str(step)]
                if step:
                    previous = grants[issue+5]['arrived_ns'] if step == 1 else calls[start+7]['arrived_ns']
                for lane, key in enumerate(keys):
                    if step == 1:
                        v.updated(pairs[lane], key, calls[start+4+lane])
                    row = ticks[t+2*step+lane]
                    fields = ('plan','index','lane','version','step','installed_ns')
                    require(row.keys() == {*fields,'available_ns','tick_ns','issued_ns','received_ns','decisions'}
                            and run.encode([row[f] for f in fields]) == run.encode(
                                [v.PLAN,i,lane,version,step,ticks[t+lane]['installed_ns']]), 'bad tick index')
                    tick, issued, received, arrival = [row[k+'_ns'] for k in ('tick','issued','received','available')]
                    require(all(map(natural,(tick,issued,received))) and previous <= tick <= issued <= received
                            < calls[start+4+2*step]['sent_ns'], 'decision out of order')
                    previous = received
                    if (case in ('healthy','neighbor') and step == 1) or (case == 'delayed' and step == 2):
                        require(natural(arrival) and grants[issue+5]['arrived_ns'] <= arrival < tick
                                and (step == 1 or calls[start+7]['arrived_ns'] <= arrival), 'wrong review order')
                        peer = 1-lane if case == 'neighbor' else lane
                        event = v.review_event(key, grants[issue+4+peer])
                        v.s.feed(pairs[lane]['reviewed'], event, arrival)
                    else:
                        require(arrival is None, 'unexpected review')
                    expected = {arm: obs.decide(tick) for arm, obs in pairs[lane].items()}
                    require(run.encode(expected) == run.encode(row['decisions']), 'decision mismatch')
                    # Omit BOTH later channels. No time is assigned to this retrospective prediction.
                    hidden = silent[lane]['reviewed'].decide(tick)
                    revoked = step > 0 and mandates[issue+4+lane]['revoked']
                    flag = expected['reviewed']['mandate_status'] == 'revoked_mandate'
                    elapsed = received - calls[start+lane]['sent_ns']
                    intervals[step].append(elapsed)
                    counts['late'] += int(elapsed > v.s.BUDGET)
                    side = 'revoked' if revoked else 'retained'
                    counts[side] += 1
                    counts[side+'_flag'] += int(flag)
                    counts['unresolved'] += int(len(expected['reviewed']['phases']) != 1)
                    loss[step][side+'_q0'] += int(hidden['phases'] == ['q0'])
                    for arm, answer in expected.items():
                        require(answer['phases'] in (['q0'], list(PHASES)), 'unplanned interpretation')
                        ordinary = answer['phases'] == ['q0']
                        counts[arm+'_'+side+'_q0'] += int(ordinary)
                        counts[arm+'_'+side+'_on_time'] += int(ordinary and received < answer['valid_until_ns']
                                                                and elapsed <= v.s.BUDGET)
    return dict(plan=v.PLAN,observer_commit='d8d1c67ae87d94073c91ed2ebc856f4b9e471df3',pins=HASHES,
                totals=dict(totals,ticks=len(ticks),decisions=2*len(ticks)), budget_ns=v.s.BUDGET,
                delay={str(step):summary(values) for step,values in intervals.items()},
                live=dict(groups), retrospective_both_lost={str(k):dict(c) for k,c in loss.items()},
                independently_labelled_attack_phases=0, corporate_phase_accuracy=None)


if __name__ == '__main__':
    report = score(*load())
    if sys.argv[1:] == ['--verify']:
        require(report == run.parse((ROOT / 'summary.json').read_bytes()), 'review results changed')
        print('revocation trial reproduced')
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
