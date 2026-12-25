"""Paired attribution of a locally consumed decision, including sensitivity."""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
import sys
import verify130b
from score130 import HERE, LIMIT, check, rank, cells, clock_summary, passed, Assignment, Invocation
from phase_local_row import LocalRow

PINS = ('7a83220061411a28a6ea5cfe48b1b53e5d0e668c9f3ec8a780f08e97a9337258',
        'd636f6f80509ef35722ae4be262969b97f7a57424d4d170949bd0250c905f12a')


def replays(m):
    key = Invocation(*m['key'])
    issued, prepared, start, observed, _, _, delivered = m['t']
    a = Assignment(key,m['version'],m['registered'],issued)
    b = Assignment(key,m['exec_version'],m['exec_owner'],m['exec_at'])

    def infer(plan, actual, used=m['used']):
        tracker = LocalRow(plan,actual,complete=True,exercise=True)
        value = tracker.first(key,start,observed,m['receiver'],m['kind'],m['mask'],used)
        return tracker.delivered(value,start,delivered)
    replayed = infer(a,b)
    check(list(map(list,replayed))==[m['refined'],m['full'],m['shape']], 'replay')
    yield 'missing_plan',infer(None,b).used
    yield 'missing_executor',infer(a,None).used
    yield 'version',infer(a,b._replace(version='second')).used
    yield 'missing_field',infer(a,b,None).used
    yield 'swapped_field',infer(a,b,(0,2,1,3)[m['used']]).used
    for v in range(3):
        if v!=a.recipient:
            other = a._replace(recipient=v)
            yield 'one',infer(other,b).used
            yield 'common',infer(other,b._replace(recipient=v)).used


def labels(m,r):
    q = 0 if r['owner']==r['receiver'] else r['handler']
    start,end = r['start'],r['end']
    issued, prepared, _, event, _, answer, delivered = m['t']
    elapsed = delivered-start
    dur = end-start
    control = r['control_end']-r['control_start']
    cut = min(dur,control)
    stage = next((name for name,at in [('event',event),('issue',answer),('receipt',delivered)]
                  if at-start>=min(cut,LIMIT)), 'inside')
    results = {}
    for branch in ('shape','full','refined'):
        for prefix,delay,budget in (('',0,dur),('paired_',0,cut),('extra5_',5_000_000,dur)):
            results[prefix+branch] = rank(m[branch],q,elapsed+delay,budget)
    stamps = dict(actual=dur,control=control,measured=elapsed,change=dur-control,
                  before_start=prepared-m['exec_at'],registration_to_ready=prepared-issued,
                  to_event=event-start,compute=answer-event,delivery=delivered-answer)
    return q,results,stamps,stage


def pairs(bins):
    out = defaultdict(Counter)
    count = 0
    for (n,cache,h,target),(routine,other) in bins.items():
        for a,b in zip(routine,other):
            count += 1
            for key in a:
                flag = ('both' if a[key]==b[key]=='ok' else 'regular' if a[key]=='ok'
                        else 'other' if b[key]=='ok' else 'neither')
                for group in ('all',str(n),f'h{h}',f'{n}/{cache}/{h}'):
                    out[key+'/'+group][flag] += 1
    available = sum(len(a)+len(b) for a,b in bins.values())
    return dict(n=count, unmatched_calls=available-2*count, by_rule=dict(out))


def score(folder):
    files = [folder/(name+'.jsonl.gz') for name in ('seen','truth')]
    check(tuple(sha256(f.read_bytes()).hexdigest() for f in files)==PINS,'archives')
    audit = verify130b.audit(folder)
    by_group = defaultdict(lambda:defaultdict(Counter))
    metrics = defaultdict(Counter)
    timings = defaultdict(lambda:defaultdict(list))
    stages, stress, transitions = (defaultdict(Counter) for _ in range(3))
    matched, changes = defaultdict(lambda:([],[])), Counter()
    with gzip.open(files[0]) as a, gzip.open(files[1]) as b:
        for x,y in zip(a,b,strict=True):
            previous = {}
            for i,(m,r) in enumerate(zip(json.loads(x),json.loads(y),strict=True)):
                q,scores,t,stage = labels(m,r)
                n,cache,h = r['n'],r['cache'],r['handler']
                matched[n,cache,h,r['receiver']][int(q!=0)].append(scores)
                groups = ('all', str(n), f'{n}/{cache}',f"{n}/first={r['first']}")
                for branch,outcome in scores.items():
                    by_group[branch][f'{n}/{cache}/{q}'][outcome] += 1
                    for group in groups:
                        metrics[branch+'/'+group][outcome] += 1
                    old = previous.get(i//2)
                    if old is not None and old!=q:
                        transitions[branch+'/all'][outcome] += 1
                        transitions[f'{branch}/{old}->{q}'][outcome] += 1
                previous[i//2] = q
                for group in groups:
                    stages[group][stage] += 1
                    for name,v in t.items():
                        timings[group][name].append(v)
                for branch,response in replays(m):
                    outcome = rank(response,q,t['measured'],t['actual'])
                    for group in ('all',f'q{q}',f'eager{cache}'):
                        stress[f'{branch}/{group}'][outcome] += 1
                for prefix in ('','paired_'):
                    before,after = scores[prefix+'full'],scores[prefix+'refined']
                    changes[f'{prefix}full:{before}->{after}'] += 1
    for report,branch in (('refined','refined'),('full_timely','full'),
                          ('paired_timely','paired_full'),('paired_refined','paired_refined'),
                          ('shape_timely','shape')):
        check(metrics[branch+'/all']['ok']==audit[report],'totals')
    for branch,table in by_group.items():
        check(len(table)==24 and sum(sum(x.values()) for x in table.values())==12800,'groups')
        check(sum(transitions[branch+'/all'].values())==4480,'transitions')
    return dict(audit=audit,by_cell={k:cells(v) for k,v in by_group.items()},
                groups_passed={k:sum(passed(c) for c in v.values()) for k,v in by_group.items()},
                all=cells(metrics),replays=cells(stress),timelines=dict(stages),changes=changes,
                paired_operations=pairs(matched),transitions=cells(transitions),
                timings_ns={g:{name:clock_summary(seq) for name,seq in sets.items()}
                            for g,sets in timings.items()})


if __name__ == '__main__':
    data = score(HERE/'receiver130b')
    path = HERE/'result130b.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8') as out:
            json.dump(data,out,indent=2,sort_keys=True)
            out.write('\n')
    else:
        check(not sys.argv[1:] and data==json.loads(path.read_bytes()),'changed report')
    print(data['groups_passed'], data['changes'])
    for k in ('paired_refined/1','paired_refined/256','paired_refined/1/first=0',
              'paired_refined/1/first=1'):
        print(k,data['all'][k])
    print(data['timelines']['1'],data['replays']['common/all'],data['replays']['swapped_field/all'])
    print(data['paired_operations']['n'],data['paired_operations']['by_rule']['paired_refined/all'])
