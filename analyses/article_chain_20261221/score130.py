"""Audit the measured pair and replay deliberately corrupted observations."""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path
import sys
import verify130
from verify130 import check
from collect130 import FirstRow, Assignment, Invocation, Effect

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
KEYS = ('ok', 'wrong', 'uncertain', 'late')
PINS = {'seen': '349de3987e8ff172fdb94aeba4ef07005268f0db3a44d124ec449dd472e5b3c6',
        'truth':'9aa205fb6989929149421779b957646d2768fae9c2b0a342667acdff6ae6b149'}


def rank(candidates, q, elapsed, budget):
    if q not in candidates:
        return 'wrong'
    if len(candidates) != 1:
        return 'uncertain'
    return 'ok' if elapsed < min(budget, LIMIT) else 'late'


def passed(count):
    n = sum(count.values())
    return n > 0 and 5*count['ok'] >= 4*n and 20*count['wrong'] <= n


def clock_summary(values):
    seq = sorted(values)
    n = len(seq)
    return dict(n=n, median_pair=[seq[(n-1)//2], seq[n//2]], p95=seq[(95*n-1)//100],
                maximum=seq[-1])


def faults(m, neighbour):
    key = Invocation(*m['key'])
    plan = Assignment(key,m['version'],m['registered'],m['t'][0])
    active = Assignment(key,m['exec_version'],m['exec_owner'],m['exec_at'])
    _,_,start,observed,received,_,arrived = m['t']
    effect = Effect(m['receiver'],m['mask'],m['kind'],start,observed)

    def simulate(owner, execution, event=effect):
        rule = FirstRow(owner, exercise=True)
        record = rule.observe(execution, event, received, complete=True)
        return rule.delivered(record,start,received,arrived)
    base = simulate(plan,active)
    check(list(base.full)==m['full'] and list(base.shape)==m['shape'], 'replay')
    yield 'missing_owner', simulate(None, active).full
    yield 'missing_execution', simulate(plan, None).full
    yield 'other_version', simulate(plan, active._replace(version='second')).full
    yield 'other_call', simulate(plan, active._replace(key=Invocation(*neighbour['key']))).full
    yield 'missing_effect', simulate(plan, active, None).full
    yield 'missing_fields', base.shape
    for change in (1,2):
        bad = (plan.recipient+change)%3
        worse = plan._replace(recipient=bad)
        yield 'bad_owner', simulate(worse, active).full
        yield 'bad_execution', simulate(plan, active._replace(recipient=bad)).full
        yield 'bad_common', simulate(worse, active._replace(recipient=bad)).full


def cells(table):
    return {key:dict(n=sum(row.values()), **{k:row[k] for k in KEYS}, passed=passed(row))
            for key, row in sorted(table.items())}


def paired_breakdown(m, r, q):
    a,b,start,t,received,decided,delivered = m['t']
    delay = delivered-start
    actual = r['end']-start
    control = r['control_end']-r['control_start']
    paired = min(actual,control)
    observed = dict(full=rank(m['full'],q,delay,actual),
                    shape=rank(m['shape'],q,delay,actual),
                    paired=rank(m['full'],q,delay,paired),
                    paired_shape=rank(m['shape'],q,delay,paired),
                    extra5=rank(m['full'],q,delay+5_000_000,actual))
    times = dict(actual=actual, control=control, change=actual-control, measured=delay,
                 to_event=t-start, transfer=received-t, evaluation=delivered-received,
                 decision=decided-received, delivery=delivered-decided)
    stages = {'event':t, 'received':received, 'issued':decided, 'delivered':delivered}
    cutoff = min(start+paired,start+LIMIT)
    fail = next((name for name,at in stages.items() if at>=cutoff), 'inside')
    return observed, times, fail


def score(folder):
    for name,pin in PINS.items():
        check(sha256((folder/(name+'.jsonl.gz')).read_bytes()).hexdigest()==pin, 'wrong archive')
    audit = verify130.audit(folder)
    by_group = defaultdict(lambda:defaultdict(Counter))
    metrics = defaultdict(Counter)
    scenarios = defaultdict(Counter)
    failures = defaultdict(Counter)
    clocks = defaultdict(lambda:defaultdict(list))
    transitions = defaultdict(Counter)
    changes, cross = Counter(), Counter()
    seen = defaultdict(Counter)
    with gzip.open(folder/'seen.jsonl.gz') as a, gzip.open(folder/'truth.jsonl.gz') as b:
        for x,y in zip(a,b,strict=True):
            batch, truth = json.loads(x), json.loads(y)
            previous = {}
            for i,(m,r) in enumerate(zip(batch,truth,strict=True)):
                q = r['handler'] if r['owner']!=r['receiver'] else 0
                scope = f"{r['n']}/{r['cache']}"
                groups = ('all', str(r['n']), scope, f"{r['n']}/first={r['first']}")
                scores,times,fail = paired_breakdown(m,r,q)
                for mode,outcome in scores.items():
                    by_group[mode][scope+'/'+str(q)][outcome] += 1
                    for group in groups:
                        metrics[mode+'/'+group][outcome] += 1
                    prior = previous.get(i//2)
                    if prior is not None and prior != q:
                        transitions[mode+'/'+str(prior)+'->'+str(q)][outcome] += 1
                        transitions[mode+'/all'][outcome] += 1
                previous[i//2] = q
                for group in groups:
                    failures[group][fail] += 1
                    for k,v in times.items():
                        clocks[group][k].append(v)
                for branch, response in faults(m,batch[i^2]):
                    scenarios[branch][rank(response,q,times['measured'],times['actual'])] += 1
                for control, alternative in (('shape','full'), ('paired_shape','paired'),
                                             ('full','paired')):
                    changes[f"{control}:{alternative}/{scores[control]}:{scores[alternative]}"] += 1
                seen[scope,m['receiver'],m['kind'],m['mask']][q] += 1
                cross[scope,r['receiver'],r['handler'],int(q!=0)] += 1
    for check_key,mode in [('full_timely','full'), ('shape_timely','shape'),
                            ('paired_timely','paired'), ('extra_5ms_timely','extra5')]:
        check(metrics[mode+'/all']['ok']==audit[check_key], 'independent totals')
    check(sum(transitions['full/all'].values())==audit['transitions'], 'transitions')
    for count in by_group.values():
        check(len(count)==24 and sum(sum(x.values()) for x in count.values())==12800,'groups')
    # One observation per side per pair, identical input row and receiver.
    pairs = sum(min(cross[key[:-1]+(0,)],cross[key[:-1]+(1,)]) for key in cross if key[-1]==0)
    overlaps = Counter()
    for (group,_,_,_),bins in seen.items():
        if 0 in bins and len(bins)>1:
            overlaps[group] += sum(bins.values())
    return dict(audit=audit, evidence_pairs=pairs, shared_evidence_calls=dict(overlaps),
                all=cells(metrics), by_cell={k:cells(v) for k,v in by_group.items()},
                groups_passed={k:sum(passed(c) for c in v.values()) for k,v in by_group.items()},
                replays=cells(scenarios), timelines=dict(failures), changes=dict(changes),
                transitions=cells(transitions), timings_ns={g:{name:clock_summary(seq)
                    for name,seq in sets.items()} for g,sets in clocks.items()})


if __name__ == '__main__':
    data = score(HERE/'receiver130')
    path = HERE/'result130.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8') as out:
            json.dump(data,out,indent=2,sort_keys=True)
            out.write('\n')
    else:
        check(not sys.argv[1:] and data==json.loads(path.read_bytes()),'changed report')
    print(data['groups_passed'], data['evidence_pairs'], data['shared_evidence_calls'])
    for k in ('full/1','paired/1','full/256','paired/256'):
        print(k,data['all'][k])
    print(data['timelines']['1'],data['replays']['bad_common'])
