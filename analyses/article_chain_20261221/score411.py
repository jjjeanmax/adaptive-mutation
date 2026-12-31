"""Join the sealed use ledger to published test labels only here."""
from collections import Counter, defaultdict
from pathlib import Path
import json

from capture403 import records, require
from phase_roster411 import Notice, Applied, Pending, Answer

HERE = Path(__file__).resolve().parent


def diagnostics(scope, masks, old, actual):
    rev = 1 if old == actual else 2
    jobs = scope.jobs

    def notice(k, which):
        return Notice(scope, k, frozenset(j for i,j in enumerate(jobs) if which & (1<<i)))

    first, last = notice(1, old), notice(rev, actual)
    stamp = Applied(scope, rev, actual.bit_count())
    stale = Applied(scope, 1, old.bit_count())

    def obtain(events, message, closed=True):
        p = Pending(scope, masks, closed=closed)
        for event in events:
            require(p.observe(event))
        return p.receive(message)

    def believe(chosen):
        return Answer(chosen, chosen, tuple(m if chosen & (1<<k) else 0
                                            for k,m in enumerate(masks)), chosen.bit_count())

    # If two consumers are present, this naive comparator chooses by local
    # job identifier. The assignment of job numbers was shuffled before use.
    smallest = min(j for k,j in enumerate(jobs) if actual & (1<<k))
    return dict(first=believe(old), single=believe(1 << jobs.index(smallest)),
                lost_change=obtain([first], stamp), count=obtain([], stamp),
                lost_stamp=obtain([first,last], None), lost_both=obtain([first], None),
                stale_pair=obtain([first], stale), open=obtain([first,last], stamp, False))


def timing(control, test):
    actual, answer, changed, sent, entry, seen, first, done, confirmed = test
    require(actual == control[0] and control[1] is None)
    for _,_,c,s,e,t,r,d,b in (control,test):
        require(0 < c <= s <= e <= b <= t <= r <= d)
    require(not answer.automatic_defender_action_authorized)
    # Compare elapsed time to observed data handling in the paired run.
    # Preserve all ties. No jitter correction or estimated wire delay.
    horizons = (250000000, first, control[6], changed+control[6]-control[2],
                sent+control[6]-control[3], entry+control[6]-control[4])
    lead = min(horizons)-seen
    return (seen < min(horizons[:2]), seen < min(horizons[:3]),
            seen < min(horizons[:4]), seen < min(horizons[:5]),
            entry < seen and lead > 0, entry < seen and lead > 50000,
            confirmed < seen and lead > 0 and seen-confirmed < control[6]-control[8]), (
                seen, control[6], first, first-control[6], done-control[7],
                seen-entry, control[6]-control[4], lead, seen-confirmed, control[6]-control[8])


def metrics(answer, truth, actual, arm_time=None):
    requested = [j for j in (0,1) if actual & (1<<j)]
    roster = answer.must == answer.may == actual
    missing = (answer.may & actual != actual or answer.must & actual != answer.must
               or answer.count not in (None, actual.bit_count()))
    right = roster and all(answer.phases[j] == truth[j] for j in requested)
    excluded = missing or any(not answer.phases[j] & truth[j] for j in requested)
    require(not (right and excluded))
    obs = dict(n=1, roster=int(roster), incompatible=int(missing),
               correct=int(right), excluded=int(excluded))
    if arm_time is not None:
        for name, flag in zip(('own','start','change','sent','strict','plus50us','confirmed'),
                              arm_time, strict=True):
            obs[name] = int(right and flag)
        obs['room'] = int(arm_time[4])
    return obs


def quantiles(rows):
    results = {}
    for key, times in zip(('received','ctrl_read','read','read_delta','use_delta',
                           'after_entry','ctrl_after_entry','strict_margin','check','control_window'),
                          zip(*rows,strict=True),strict=True):
        values = sorted(times)
        results[key] = [values[(len(values)*p-1)//100] for p in (5,50,95)]
    return results


def validate(groups):
    old = json.loads((HERE/'results403b.json').read_bytes())
    closed = json.loads((HERE/'results403c.json').read_bytes())['results']
    for tag, sub, category, what in (
            ('dual','pairs','pairs','all'),('dual_diff','diff','pairs','diff'),
            ('individual','paired_calls','calls','all')):
        for arm, expected in (('full',old[category]['full/'+what]),
                              ('loss',closed[sub]['closure'])):
            for field in ('n','excluded','correct'):
                require(groups[tag][arm][field] == expected[field])


def score(rows):
    groups = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    refs = Counter()
    for (name,key,batch), (lab,identity,lines) in zip(rows,records(True),strict=True):
        require((name,key) == (lab,identity))
        for i,j,histories,forecasts,initial,trials in batch:
            q = lines[1][j]
            require(lines[0][i] == 0)
            truth = (1, 1<<q)
            require({trial[2][0][0] for trial in trials} == {1,2,3})
            same = histories[0]
            for label,flag in zip(('same','exact','visible'),histories,strict=True):
                refs[label] += int(flag)
                refs[label+'_diff'] += int(flag and q!=0)
            refs['pairs'] += 1
            for scope, order, triple in trials:
                control, full, loss = triple
                actual = control[0]
                delta = ('kept' if initial == actual else 'revoke' if initial == 3 else
                         'add' if actual == 3 else 'switch')
                tags = ['all',delta, name]
                if actual == 3:
                    tags.append('dual')
                    if q:
                        tags.extend(('dual_diff','dual_q'+str(q)))
                    if same:
                        tags.append('dual_same_history')
                else:
                    side = actual-1
                    target = (0,q)[side]
                    tags.extend(('individual', 'line'+str(side), 'q'+str(target)))
                    if q:
                        tags.append('individual_diff')
                if order[0] == 'control':
                    tags.append('control_first')
                for num,(arm,run) in enumerate((('full',full),('loss',loss))):
                    ans = run[1]
                    require(ans.must == ans.may == actual and ans.count == actual.bit_count())
                    require(all(m == (forecasts[num][idx] if actual & (1<<idx) else 0)
                                for idx,m in enumerate(ans.phases)))
                    timely, clocks = timing(control,run)
                    delays[arm].append(clocks)
                    stat = metrics(ans,truth,actual,timely)
                    for tag in tags:
                        groups[tag][arm].update(stat)
                for arm,ans in diagnostics(scope,forecasts[0],initial,actual).items():
                    stat = metrics(ans,truth,actual)
                    for tag in tags:
                        groups[tag][arm].update(stat)
    validate(groups)
    return dict(groups=groups, pair_count=refs, ns={k:quantiles(v) for k,v in delays.items()})
