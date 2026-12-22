"""Reconcile immutable, pseudonymous guest data and the coordinator, without a network."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import sys

from observer import ARMS, POLICIES, RANKS, DEADLINE, ALL, estimate, check


HERE = Path(__file__).resolve().parent
INDEX = '678562863c4bf2c82a80fae012a71d61567597ba303daaede02761687b7a197c'
PLAN = '8651408ff26eeabfb8e862a0cad3c8d6ee465891'
PIN = 'b4672a7ca18ab946102ff4209ba37707818c868dc85f08da87fb77003513a251'
PEERS = ('source','worker','audit','source','worker','sink')


def digest(data):
    return sha256(data).hexdigest()


REPEAT = '0be8cba0ef6ded58d3b967fdf667f2f8ed8a4be7cc6042cc0cde95f55faae394'
REPEAT_PLAN = 'fd37ceef5107fe3e6e891042b8432b510aa7f9b1'
REPEAT_PIN = 'f3265ed70697edcb66e78a2804c63a3999248a24be326300e991620f818a451f'


def read(root,repeat=False):
    blob = (root/'index.json').read_bytes()
    check(digest(blob)==(REPEAT if repeat else INDEX))
    index = json.loads(blob)
    data = {}
    for name,pin in index.items():
        raw = (root/name).read_bytes()
        check(digest(raw)==pin)
        data[name.split('.')[0]] = (json.loads(raw) if name.endswith('.json') else
                                     [json.loads(line) for line in raw.splitlines()])
    public = data['public']
    check(public['plan']==(REPEAT_PLAN if repeat else PLAN))
    check(public['truth_sha256']==index['truth.jsonl']==(REPEAT_PIN if repeat else PIN))
    names = ('paired.py','paired_guest.py','replica.py') if repeat else ('collect.py',)
    for name in ('observer.py','guest.py',*names):
        normalized = (HERE/name).read_bytes().replace(b'\r\n',b'\n')
        check(public['code'][name]==digest(normalized))
    check(data['frozen']['pins']=={name:index[name] for name in ('calls.jsonl','predictions.jsonl')})
    for name,n in dict(calls=7200, predictions=1200, truth=1200, worker=2400, source=2400,
                       sink=1200, audit=1200, sink_final=9600).items():
        check(len(data[name])==n)
    return data


def paired_response(view, result, channel, c, target, weights, r, extra):
    normal, optional, both = [4,0],[0,4],[4,4]
    expected = optional if extra else normal
    support = [normal,optional,both] if c==4 else [expected]
    if c==(3 if extra else 2):
        support.append(both)
    check(weights in support and result==[channel,1,1])
    tests = []
    for j,(x,y) in enumerate([(0,0)]*3+[(1,0),(0,1),(1,1)]):
        record = view['samples'][j]
        if c==5 and j==4:
            check(record is None)
            tests.append(None)
            continue
        check(record[0]==[channel,x,y])
        selected = target ^ int(bool(x and weights[0] or y and weights[1]))
        check(record[1]==selected)
        tests.append(selected)
    return tests,int(sum(weights)>r)


def reconcile(data,repeat=False):
    if repeat:
        from paired import estimate as classify
    else:
        classify = estimate
    seq,clock = Counter(),Counter()
    unique,design = set(),defaultdict(set)
    prev = 0
    receipts = iter(data['sink_final'])
    actions = [None,['items',2],['grant',1],['lookup',77],['bridge',1],['retain',21]]
    for i,(pred,truth) in enumerate(zip(data['predictions'],data['truth'],strict=True)):
        c = 1+i//200
        coord = {k:pred[k] for k in ('session','tasks','ops','version')}
        session,tasks,ops,version = coord.values()
        check(version==1+i%2 and truth['condition']==c)
        if i%2:
            check((session,tasks)==previous)
        else:
            previous = session,tasks
            for key in [session,*tasks]:
                check(key not in unique)
                unique.add(key)
        for key in ops:
            check(key not in unique)
            unique.add(key)
        design[c,version].add(tuple(zip(truth['modes'],truth['extra'],strict=True)))
        calls = data['calls'][i*6:i*6+6]
        for j,(peer,call) in enumerate(zip(PEERS,calls,strict=True)):
            req,ans = call['request'],call['reply']
            check(peer==call['peer'] and data[peer][seq[peer]]==ans)
            seq[peer] += 1
            check(seq[peer]==ans['seq'] and ans['local_ns']>clock[peer])
            clock[peer] = ans['local_ns']
            check(all(req[k]==ans[k]==v for k,v in coord.items()))
            check(req['nonce']==ans['nonce'] and req['nonce'] not in unique)
            unique.add(req['nonce'])
            check(prev<=call['sent_ns']<=call['arrived_ns'])
            prev = call['arrived_ns']
            if j==2:
                check(prev<pred['tick_ns']<=pred['issued_ns']<=pred['received_ns'])
                prev = pred['received_ns']
        check(pred['answer']==classify(coord,*calls[:3],pred['tick_ns']))
        positional = classify(coord,*calls[:3],pred['tick_ns'],by_key=False) if repeat else None
        expected = calls[0]['reply']['expected']
        ranks,selected = [calls[k]['reply'][name] for k,name in [(3,'ranks'),(4,'selected')]]
        check(calls[1]['request']['expected']==expected==req['expected'])
        check(calls[4]['request']['ranks']==ranks and req['selected']==selected and ans['stored']==8)
        start = calls[0]['sent_ns']
        elapsed = pred['received_ns']-start
        delivery = prev-start
        for lane,answer in enumerate(pred['answer']):
            mode,extra,w = (truth[k][lane] for k in ('modes','extra','weights'))
            check(1<=mode<=5 and type(extra) is bool)
            target,r = expected[lane],ranks[lane]
            check(target in (0,1) and r in RANKS)
            view = calls[2]['reply']['views'][lane]
            check(view==calls[1]['reply']['views'][1-lane if c==6 else lane])
            check(view['expected']==target and view['task']==tasks[lane] and view['op']==ops[lane])
            if repeat:
                tests,outside = paired_response(view,calls[4]['reply']['responses'][lane],
                                                actions[mode][0],c,target,w,r,extra)
                check(answer['valid'] and positional[lane]['valid']==(c!=6))
            else:
                lo,hi = ((1,7) if c in (4,3 if extra else 2) else (5,7) if extra else (1,3))
                check(lo<=w<=hi and view['result']==actions[mode])
                tests = [target ^ (w>rank) for rank in [8,8,8,2,4,6]]
                if c==5:
                    tests[4] = None
                check(view['probes']==tests and answer['valid']==(c!=6))
                outside = int(w>r)
            check(selected[lane]==target^outside)
            risks = {name:Fraction(*values[RANKS.index(r)]) for name,values in answer['risk'].items()}
            allowed = dict(open=True,local=not outside)
            for name in ('one','full'):
                allowed[name] = answer['valid'] and risks[name]<Fraction(1,2)
                check(req['allow'][lane][name]==allowed[name])
            for name in POLICIES:
                entry = next(receipts)
                check(entry==dict(session=session,task=tasks[lane],op=ops[lane],policy=name,
                                  selected=selected[lane],value=selected[lane] if allowed[name] else None))
            yield dict(c=c,task=tasks[lane],v=version,truth='q'+str(mode if extra else 0),extra=extra,
                       outside=outside,allowed=allowed,risks=risks,phases=(dict(answer['phases'],position=positional[lane]['phases']['full'])
                               if repeat else answer['phases']),
                       elapsed=elapsed,delivery=delivery,initial=target,action=mode,probes=tuple(tests))
    check(len(design)==12 and all(len(v)==100 for v in design.values()))
    check(prev<=data['frozen']['frozen_ns'] and next(receipts,None) is None)

def summary(rows):
    by_arm = {}
    for arm in rows[0]['phases']:
        counts = defaultdict(Counter)
        history, changes = {},Counter(total=0,both=0)
        for row in rows:
            truth = row['truth']
            candidates = row['phases'][arm]
            hit = candidates==[truth] and row['elapsed']<=DEADLINE
            key = row['task']
            if row['v']==2:
                old,good = history[key]
                if old!=truth:
                    changes.update(total=1,both=int(good and hit))
            history[key] = truth,hit
            for name in ('all',truth):
                counts[name].update(n=1,timely=int(hit),wrong=int(len(candidates)==1 and truth not in candidates),
                                    excluded=int(truth not in candidates),ambiguous=int(len(candidates)>1),
                                    late_correct=int(candidates==[truth] and not hit))
        for p in ALL:
            a = counts[p]
            a['passes_observed_counts'] = bool(a['n'] and 5*a['timely']>=4*a['n'] and 20*a['excluded']<=a['n'])
        by_arm[arm] = dict(phases=counts,changes=changes)

    forecasts = {}
    for arm in ('base','one','full'):
        score = 0
        bins = defaultdict(Counter)
        for row in rows:
            risk,outside = row['risks'][arm],row['outside']
            bins[str(risk)].update(n=1,unexpected=outside)
            score += (risk-outside)**2
        forecasts[arm] = dict(brier=str(score/len(rows)),calibration=bins)

    effects = {}
    for name in POLICIES:
        tally = Counter()
        for row in rows:
            take = row['allowed'][name]
            outside = row['outside']
            extra = row['extra']
            tally.update(accepted=int(take),outside=outside,passed_outside=int(take and outside),
                         normal_permitted=int(not extra and not outside),
                         normal_lost=int(not take and not extra and not outside),
                         extra_permitted_passed=int(take and extra and not outside),
                         any_permitted_lost=int(not take and not outside))
        effects[name] = tally
    # Compare identical disclosed physical evidence, irrespective of serial identifiers.
    groups = defaultdict(Counter)
    for row in rows:
        signature = row['initial'],row['action'],row['probes']
        groups[signature][row['truth']] += 1
    timing = {k:dict(pairs_on_time=sum(r[k]<=DEADLINE for r in rows)//2,maximum_ns=max(r[k] for r in rows))
              for k in ('elapsed','delivery')}
    return dict(n=len(rows),arms=by_arm,forecasts=forecasts,policies=effects,timing=timing,
                distinct_physical_responses=len(groups),
                conflicting_groups=sum(len(g)>1 for g in groups.values()),
                best_singleton_by_physical_response=sum(max(g.values()) for g in groups.values()))


def report(repeat=False):
    folder = HERE/('repeat' if repeat else 'measured')
    rows = list(reconcile(read(folder,repeat),repeat))
    return dict(index=REPEAT if repeat else INDEX,all=summary(rows),by_condition={
        str(c):summary([r for r in rows if r['c']==c]) for c in range(1,7)})


if __name__=='__main__':
    again = '--repeat' in sys.argv
    if again:
        sys.argv.remove('--repeat')
    data = report(again)
    target = HERE/('repeat_result.json' if again else 'result.json')
    if sys.argv[1:]==['--verify']:
        check(data==json.loads(target.read_bytes()))
        print('Reconciled 7200 calls, 2400 forecasts and 9600 terminal records.')
    else:
        check(sys.argv[1:]==['--write'])
        with target.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
