"""Use the independent service journal to establish termination at the decision boundary."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from . import eve_early as e, eve_revocation_score as audit, revocation_journal, run
from ..evaluate import natural, require
from ..relation import PHASES

ROOT = Path(__file__).with_name('eve_early_measured')
HASHES = {
    'calls': '11f32caaac012209c96f5ecf74e51df95e26b03c44c3ed8c3bbd4dc5370df64e',
    'journal': 'f11fd1fded124866582a3a4f6cc129dc9d434f73b07b5ddccf1a8e7fc241fcff',
    'grants': 'bf6034f43f48f73854b99606fd15f53aa9e8eec81e30a4875e708306e32e2b35',
    'mandates': 'fb3064a690edfa7c5cf8d34de44423cfc85fdc159271fb5e4b0f33b86e22d4c5',
    'ticks': 'edafecfb724d9348b6148b6d0d58c005d7e23b8eb121e1da9bbc0be8d588d775',
}


def load():
    return audit.load(ROOT, HASHES)


def score(calls, journal, grants, mandates, ticks, *, notices=False):
    schedule = list(e.schedule())
    lanes = [j for i,_ in schedule for j in (i,1-i)]
    totals = revocation_journal.verify(calls,journal,grants,mandates,early_lanes=lanes)
    require(totals['sessions'] == len(schedule) and len(ticks) == 2*totals['operations'], 'incomplete trial')
    domain = ticks[0]['decisions']['reviewed']['binding'][4]
    require(domain.startswith(('QPC/', 'CLOCK_MONOTONIC/')), 'missing clock')
    groups = defaultdict(Counter)
    intervals = defaultdict(list)
    for i, (_,visible) in enumerate(schedule):
        keys = [('fixture', row['session'], 'one', 'pages', domain, row['task'])
                for row in journal[22*i:22*i+2]]
        pairs = [e.v.renewal_pair(key) for key in keys]
        if notices:
            for key, pair in zip(keys,pairs):
                for arm, registry in [('reviewed',e.v.SOURCES), ('strict',e.v.STRICT)]:
                    sources = dict(registry, mandate=dict(registry['mandate'], report_withdrawal=True))
                    pair[arm] = e.v.TaskPhaseObserver(key, sources, measured_work=True)
        for j in (0,1):
            start, issue, t = 22*i+10*j, 12*i+6*j, 8*i+4*j
            previous = grants[issue+3]['arrived_ns']
            for lane, key in enumerate(keys):
                stamp = ticks[t+lane]['installed_ns']
                require(natural(stamp) and previous <= stamp, 'premature context')
                e.v.install(pairs[lane],key,grants[issue+lane],calls[start+lane],calls[start+2+lane],
                            grants[issue+2+lane],lambda:stamp)
                previous = stamp
            for step in (0,1):
                if step:
                    previous = grants[issue+5]['arrived_ns']
                for lane, key in enumerate(keys):
                    row = ticks[t+2*step+lane]
                    fields = ('plan','index','lane','version','step','installed_ns')
                    require(row.keys() == {*fields,'available_ns','tick_ns','issued_ns','received_ns','decisions'}
                            and run.encode([row[f] for f in fields]) == run.encode(
                                [e.PLAN,i,lane,j+1,step,ticks[t+lane]['installed_ns']]), 'wrong tick')
                    tick, issued, received, arrival = [row[k+'_ns'] for k in ('tick','issued','received','available')]
                    require(all(map(natural,(tick,issued,received))) and previous <= tick <= issued <= received
                            < calls[start+4+4*step]['sent_ns'], 'decision out of order')
                    if step:
                        require(natural(arrival) and previous <= arrival < tick, 'review out of order')
                        # Infer completion from the service replies, never from lane or permission.
                        token = journal[start+lane]['operation']
                        progress = [k for k in range(start+4,start+8) if journal[k]['operation'] == token]
                        count = journal[progress[-1]]['parts']
                        require(count in (1,3) and count == len(progress), 'incorrect work ledger')
                        if visible:
                            record = calls[progress[-1]]
                            for obs in pairs[lane].values():
                                e.s.feed(obs,e.snapshot(key,record),record['arrived_ns'])
                        for obs in pairs[lane].values():
                            e.s.feed(obs,e.v.review_event(key,grants[issue+4+lane]),arrival)
                        status = 'revoked' if mandates[issue+4+lane]['revoked'] else 'retained'
                        work = 'ended' if count == 3 else 'running'
                        group = ('visible' if visible else 'lost')+'_'+status+'_'+work
                    else:
                        require(arrival is None, 'premature review')
                        group = 'initial'
                    expected = {arm:obs.decide(tick) for arm,obs in pairs[lane].items()}
                    if notices:
                        for arm, answer in expected.items():
                            baseline = row['decisions'][arm]
                            for field in ('phases','reason','valid_until_ns','operation_binding','context_only_phases'):
                                require(run.encode(answer[field]) == run.encode(baseline[field]), 'changed decision')
                    else:
                        require(run.encode(expected) == run.encode(row['decisions']), 'decision mismatch')
                    elapsed = received - calls[start+lane]['sent_ns']
                    intervals[step].append(elapsed)
                    counts = groups[group]
                    counts['n'] += 1
                    counts['late'] += int(elapsed > e.s.BUDGET)
                    for arm, answer in expected.items():
                        require(answer['phases'] in (['q0'], list(PHASES)), 'unplanned interpretation')
                        ordinary = answer['phases'] == ['q0']
                        counts[arm+'_q0'] += int(ordinary)
                        counts[arm+'_unknown'] += int(not ordinary)
                        counts[arm+'_timely'] += int(ordinary and received < answer['valid_until_ns']
                                                      and elapsed <= e.s.BUDGET)
                        counts[arm+'_flag'] += int(answer.get('mandate_status') == 'revoked_mandate')
                        counts[arm+'_mismatch'] += int(answer.get('reason') == 'operation_mismatch')
                        if notices:
                            notice = answer.get('withdrawal_notice')
                            counts[arm+'_notice'] += int(notice is not None)
                            if notice:
                                require(step == 1 and notice['available_ns'] == arrival
                                        and notice['operation_id'] == token and notice['operation_version'] == j+1
                                        and notice['evidence_ids'] == sorted(mandates[issue+k+lane]['nonce']
                                                                             for k in (0,2,4)), 'wrong notice')
                    previous = received
    if notices:
        return dict(retrospective=True, original_time_measured_for_notice=False, groups=dict(groups))
    return dict(plan=e.PLAN,observer_commit='b9676125b949cb8d6fdffbfcfd6c6ccf9e7c9181',pins=HASHES,
                totals=dict(totals,ticks=len(ticks),decisions=2*len(ticks)), budget_ns=e.s.BUDGET,
                delay={str(step):audit.summary(values) for step,values in intervals.items()},live=dict(groups),
                independently_labelled_attack_phases=0, corporate_phase_accuracy=None)


if __name__ == '__main__':
    report = score(*load())
    if sys.argv[1:] == ['--verify-notices']:
        require(report == run.parse((ROOT / 'summary.json').read_bytes()), 'early results changed')
        notices = score(*load(), notices=True)
        require(notices == run.parse(ROOT.with_name('early_notices.json').read_bytes()), 'notices changed')
        print('retrospective notice checks matched')
    elif sys.argv[1:] == ['--verify']:
        require(report == run.parse((ROOT / 'summary.json').read_bytes()), 'early results changed')
        print('early completion trial reproduced')
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
