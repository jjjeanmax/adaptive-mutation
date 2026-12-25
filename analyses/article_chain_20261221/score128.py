"""Counters and matched comparisons for the pre-registered receiver trial."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import verify128 as independent
from collect128 import Ticket, Invocation, Insert, require, DUE_NS

HERE = Path(__file__).resolve().parent
PINS = ['51fcbebbf3f2dc23407c2aa3973b63f1ff4ad9f2c95c0e326c5dd677336249c6',
        'ea065e83dc71b2b3fa0b2f22d087b0773916541593d89f8e68d1bda766a5840e']
METHODS = ('full','columns','kind','owner','ambiguous','empty','common','foreign','lost')
DELAYS = (0,5_000_000)


def classify(view, q, timely):
    if q not in view:
        return 'excluded'
    if len(view) != 1:
        return 'uncertain'
    return 'timely' if timely else 'late'


def check_cell(c):
    n = sum(c.values())
    return n > 0 and 5*c['timely'] >= 4*n and 20*c['excluded'] <= n


def distribution(values):
    seq = sorted(values)
    n = len(seq)
    return dict(n=n,median_pair=seq[(n-1)//2:n//2+1],p95=seq[(n*95-1)//100],maximum=seq[-1])


def observations(row):
    x = tuple(tuple(doc) for doc in row['docs']), row['receiver']
    c,k = tuple(row['columns']),row['kind']
    return dict(full=(*x,c,k),columns=(*x,c),kind=(*x,k),owner=x,
                receiver_only=(x[1],c,k),usage_only=(c,k))


def replay(row,neighbor):
    # Recompute at the original decision clock, without reading any reference.
    from phase_handoff import infer, ALL
    key = Invocation(*row['key'])
    ticket = Ticket(key,tuple(map(tuple,row['docs'])))
    start,event,received,decided,_ = row['t']
    insert = Insert(key,row['receiver'],tuple(row['columns']),row['kind'],start,event)
    require(infer(ticket,insert,received).full == ALL, 'exercise scope')
    views = infer(ticket,insert,received,exercise=True)
    require(tuple(map(tuple,row['views'][:4])) == (
        tuple(views) if decided < start+DUE_NS else (ALL,)*4),'model replay')
    require(infer(ticket,insert._replace(key=Invocation(*neighbor['key'])),
                  received,exercise=True).full==ALL,'wrong owner')


def loaded(folder):
    source = independent.audit(folder)
    require(source['sha256_lf']==PINS,'frozen trial')
    data = []
    with (folder/'handoff128.jsonl').open('rb') as obs, (folder/'truth128.jsonl').open('rb') as ref:
        for line,hidden in zip(obs,ref,strict=True):
            batch = json.loads(line)
            for i,row in enumerate(batch):
                replay(row,batch[i^2])
            for i,(row,fact) in enumerate(zip(batch,json.loads(hidden),strict=True)):
                fact['q'] = 0 if fact['receiver']==fact['owner'] else fact['handler']
                fact['prev'] = data[-1][1]['q'] if i%2 else None
                data.append((row,fact))
    return source,data


def diagnostic(data):
    classes = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    counts = defaultdict(Counter)
    paired = defaultdict(lambda:[[],[]])
    for row,fact in data:
        n,cache,q = fact['n'],fact['cache'],fact['q']
        group = f'{n}_{cache}'
        start,event,received,decided,delivered = row['t']
        end = fact['end']
        for k,signal in observations(row).items():
            classes[k][signal][q] += 1
        for g in ('all',group):
            counts[g].update(total=1,first=event<end,seen=received<end,
                             issued=decided<end,delivered=delivered<end,
                             in_budget=delivered < start+DUE_NS)
            for k,lag in [('work',end-start),('first_record',event-start),
                          ('incoming',received-event),('compute',decided-received),
                          ('outgoing',delivered-decided),('total',delivered-start),
                          ('margin',end-delivered)]:
                delays[g][k].append(lag)
        # Match identical operations with the same actual destination by
        # ordinal rank in the frozen log, without using output or clocks.
        key = (n,cache,fact['handler'],fact['receiver'])
        paired[key][int(q!=0)].append((row,fact))
    limits = {}
    for k,buckets in classes.items():
        limits[k] = dict(groups=len(buckets),maximum=sum(max(c.values()) for c in buckets.values()),
                         ambiguous=sum(c.total() for c in buckets.values() if len(c)>1))
    pairs = defaultdict(Counter)
    for (n,cache,_,_), (routine,other) in paired.items():
        for (r,rf),(s,sf) in zip(routine,other):
            require(observations(r)['receiver_only']==observations(s)['receiver_only'],
                    'paired inputs')
            for g in ('all',f'{n}_{cache}'):
                pairs[g]['total'] += 1
                for i,method in enumerate(METHODS):
                    both = all(rec['views'][i]==[f['q']] for rec,f in ((r,rf),(s,sf)))
                    early = all(rec['t'][-1]<min(f['end'],f['start']+DUE_NS)
                                for rec,f in ((r,rf),(s,sf)))
                    pairs[g][method+'_correct'] += both
                    pairs[g][method+'_timely'] += both and early
    return dict(clocks={g:{k:distribution(v) for k,v in lags.items()} for g,lags in delays.items()},
                before_end=counts,limits=limits,matched=pairs)


def evaluate(data,delay):
    cells = {k:defaultdict(Counter) for k in METHODS}
    transitions = {k:defaultdict(Counter) for k in METHODS}
    totals = defaultdict(Counter)
    errors = defaultdict(set)
    summary = defaultdict(Counter)
    versus = defaultdict(Counter)
    per_group = defaultdict(Counter)
    for row,fact in data:
        q,prev = fact['q'],fact['prev']
        now = row['t'][-1]+delay
        timely = now < min(fact['start']+DUE_NS,fact['end'])
        cell = '{}_{}_{}'.format(fact['n'],fact['cache'],q)
        status = {}
        for k,view in zip(METHODS,row['views'],strict=True):
            outcome = classify(view,q,timely)
            status[k] = outcome
            cells[k][cell][outcome] += 1
            totals[k][outcome] += 1
            if prev is not None and prev != q:
                transitions[k][f'{prev}_{q}'][outcome] += 1
                summary[k]['changes'] += 1
                summary[k]['timely_after_change'] += outcome=='timely'
            if q not in view:
                errors[k].add(row['key'][0])
                summary[k].update(early_exclusion=timely,wrong_single=len(view)==1,
                                  early_wrong_single=timely and len(view)==1)
            if k=='full':
                per_group['{}_{}'.format(fact['n'],fact['cache'])][outcome] += 1
        for k in METHODS[1:4]:
            better = status['full']=='timely'
            control = status[k]=='timely'
            versus[k]['both' if better and control else 'gain' if better else
                      'loss' if control else 'neither'] += 1
    for k in METHODS:
        summary[k]['sessions_with_exclusion'] = len(errors[k])
        summary[k]['passed'] = sum(map(check_cell,cells[k].values()))
        require(len(cells[k])==24 and totals[k].total()==12800 and summary[k]['changes']==4480,
                'coverage')
        require(all(c.total()==(1600 if g.endswith('_0') else 320) for g,c in cells[k].items()),
                'groups')
    return dict(delay_ns=delay,totals=totals,methods=summary,full_by_group=per_group,
                vs_control=versus,cells=cells,transitions=transitions)


def calculate():
    source,data = loaded(HERE/'receiver128')
    return dict(source=source, **diagnostic(data),
                actual=evaluate(data,0),delay5=evaluate(data,DELAYS[1]))


if __name__=='__main__':
    dest = HERE/'receiver128_result.json'
    result = calculate()
    if sys.argv[1:]==['--write']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(not sys.argv[1:] and result==json.loads(dest.read_bytes()),'reproduction')
    print(result['actual']['totals']['full'], result['actual']['methods']['full'])
