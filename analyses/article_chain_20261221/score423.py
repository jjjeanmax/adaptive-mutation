"""Only after locking responses and predictions, align actual times and controls."""
from bisect import bisect_right
from collections import Counter, defaultdict
from math import ceil

import audit423
import pair423
import score422 as old
from score422 import prev, require, check, shared, inside, BOUND, DELAYS

ARMS = ('codes','wide','effect','safe')


def candidates(row,d,out,delays):
    times = [s for s,q,r in row['truth']]
    pending = defaultdict(dict)
    inbox = {(t,i):(r,h,issue,at) for t,i,r,h,issue,at in row['more']}
    require(len(inbox)==len(row['more']))
    for side,jobs in enumerate(row['jobs']):
        for job in jobs:
            prior = None
            count = 0
            rank0 = 0
            begin = None
            for i,((rank,issue,masks),gate,message) in enumerate(zip(
                    job['extra'],job['gate'],job['messages'],strict=True)):
                entered,wake = gate[0],gate[-1]
                # Diagnose genuine early ambiguity, including silent pauses.
                group = job['effects'][rank0:rank]
                rank0 = rank
                code = 4 if group==['items'] else 5 if group==['ticket','session'] else 0
                if code != prior or not code:
                    begin = job['gate'][i-1][0] if i else None
                    count = 0
                count += 1
                prior = code
                j = bisect_right(times,issue)-1
                before_end = j>=0 and issue<row['stop']
                if before_end:
                    q = row['truth'][j][1] if side else 0
                    if (code and count in (3,4) and begin is not None
                            and job['gate'][i-1][-1]-begin >= (176_000_000,616_000_000)[d]+1000):
                        out[f'undecided/q{code}/{count}'].update(
                            n=1,stay=int(q==code-1),advance=int(q==code),
                            other=int(q not in (code-1,code)))
                if not any(any(col) for col in masks):
                    continue
                actual,seen,stamp,at = inbox.pop((job['token'],i))
                require((actual,seen,stamp)==(rank,masks,issue) and at>=issue)
                delays['added'].append(at-issue)
                for k,outputs in enumerate(masks):
                    baseline = message[3][1][k][1]
                    for name,v in zip(ARMS,(*outputs,outputs[-1]),strict=True):
                        if v is None:
                            continue
                        tag = name+('_loss' if k else '')
                        if not before_end:
                            out['outside/'+tag].update(n=1)
                            continue
                        mask = v|1 if name=='safe' else v
                        target = v.bit_length()-1
                        require(v==1<<target and target in (3,4,5))
                        late = at>=min(wake,inside(row,j))
                        wrong = int(not (mask & 1<<q))
                        info = dict(n=1,wrong=wrong,routine=int(not side),late=int(late),
                                    premature=int(q==target-1),twin_excluded=int(not mask&1))
                        out[f'raw/{tag}/q{target}'].update(info)
                        if baseline is not None:
                            out[f'overlap/{tag}/q{target}'].update(
                                n=1,disagree=int(not mask & baseline))
                            continue
                        out[f'plus/{tag}/q{target}'].update(info)
                        if not side or not j or entered<times[j]:
                            continue
                        for lag in DELAYS if name=='effect' else (0,):
                            ready = at+lag*1_000_000
                            if ready < min(wake,inside(row,j),times[j]+BOUND):
                                pending[j].setdefault((tag,lag),(ready,mask))
    require(not inbox)
    return pending


def compare(b,d,l,c,pair,source,table,delays):
    row,ref = pair['1'],pair['0']
    for active,rec in enumerate((ref,row)):
        n = audit423.audit(rec,d,bool(active))
        require(n==sum(len(job['gate']) for jobs in rec['jobs'] for job in jobs))
    require(not ref['more'])
    results = old.compare(b,d,l,c,pair,source,table,defaultdict(list))
    out = defaultdict(Counter)
    for key in ('routine/cautious','routine/cautious_loss'):
        out[key].update(results[key])
    for key,stats in pair423.audit(pair).items():
        out[key].update(stats)
    for i,rec in pair.items():
        out['audit/'+i].update(
            calls=len(rec['outer']), receipts=len(rec['more']),
            pauses=sum(len(job['gate']) for jobs in rec['jobs'] for job in jobs))
    pending = candidates(row,d,out,delays)
    actual = check(row,(source,table))
    control = check(ref,None)
    variant = prev.requests(row,True,defaultdict(Counter))
    signals = prev.pauses(row,d,defaultdict(Counter))
    arrived = {call[2]:row['readings'][call[0]][2]
               for job in row['jobs'][1] for call in job['calls']}
    first, ok = {},True
    ctrl = [e for e in control[1] if e.sent<ref['stop']]
    for i,call in enumerate(actual[1]):
        if call.sent>=row['stop']:
            break
        twin = ctrl[i] if ok and i<len(ctrl) and call.route==ctrl[i].route else None
        ok = twin is not None and twin.status==call.status
        first.setdefault(call.idx,(call,twin))

    for j,(start,q,_) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        for k,postfix in enumerate(('','_loss')):
            e = event
            if e is not None:
                stamp = min(e.ready,arrived[e.sent])
                e = e._replace(placed=stamp,estimates=variant[e.sent][1][k])
            default = signals[j].get((k,1,0))
            before = None
            for name in ('base',)+ARMS:
                tag = name+postfix
                for lag in DELAYS if name=='effect' else (0,):
                    added = pending[j].get((tag,lag))
                    cue = min((z for z in (default,added) if z),default=None,key=lambda z:z[0])
                    v = shared.evaluate(e,twin,q,deadline,row['origin'],ref['origin'],1,cue)
                    if before is None:
                        before = dict(v)
                    v.update(gained=int(v['strict']>before['strict']),
                             lost=int(v['strict']<before['strict']),
                             new_excl=int(v['excluded']>before['excluded']),
                             repaired=int(v['excluded']<before['excluded']))
                    prefix = f'lag{lag}/' if lag else ''
                    out[f'{prefix}{tag}/q{q}'].update(v)
    for q in range(6):
        for suffix in ('','_loss'):
            baseline = results.get(f'receiver{suffix}/q{q}',{})
            stats = out.get(f'base{suffix}/q{q}',{})
            require(all(stats[k]==v for k,v in baseline.items()))
            require(stats.get('n',0)==out.get(f'match/q{q}',{}).get('n',0))
            require(stats.get('common',0)==out.get(f'match/q{q}',{}).get('common',0))
            require(stats==out.get(f'lag250/effect{suffix}/q{q}',{}))
    return dict(out)


def score(records,source,table):
    totals = defaultdict(lambda:defaultdict(Counter))
    blocks = []
    delays = defaultdict(list)
    for b,d,l,c,pair in records:
        counts = compare(b,d,l,c,pair,source,table,delays)
        for key,row in counts.items():
            for group in ('all',('static','mutated')[c],('fast','slow')[b]):
                totals[group][key].update(row)
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,counts=counts))
    def distribution(values):
        s = sorted(values)
        return dict(n=len(s),low=s[0],median2=s[(len(s)-1)//2]+s[len(s)//2],
                    p95=s[ceil(len(s)*.95)-1],high=s[-1])
    return dict(blocks=blocks,totals=totals,ns={key:distribution(v) for key,v in delays.items()})
