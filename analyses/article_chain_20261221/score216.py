"""Validate each application using state deltas, not the executor's selector."""
from collections import Counter, defaultdict
from itertools import product
from statistics import median
import sys
import live216 as run
from live216 import p,t,HERE,check,digest,Work,Effect,Witness,Continuation
from phase_request_history import LIMIT

PIN = 'f2a5d7aabdf17f7eec7d70eb7df1ed9c128502337566b7dc4291ee4f120f7571'
HORIZON = 'bd505bfa208b4dbdb5d986f9ab3ec904af7a69c26bdc7030960a973f9a5942b2'


def binding(state):
    return Effect(Work(*state[0]),*state[1:])


def replay(row, defect=None):
    a,b,k,v,returned,_,pre,_,mask,current,final,*_ = row
    raw,cut,_,_ = pre
    item = Witness(binding(raw[0]),*raw[1:]) if raw else None
    data = binding(current)
    if defect:
        item = item._replace(effect=item.effect._replace(once=True))
        if defect=='both':
            data = data._replace(once=True)
    obj = Continuation(Work(*a),k,returned,v[-1],verified=True)
    issue = obj.preview(item,cut,trusted=True)
    out = obj.consume(item,final[0],Work(*b),data,mask,locked=True,trusted=True)
    return list(issue),list(out)


def delta(start, end, amount):
    check(start[:3]==end[:3])
    diff = tuple(q-p for p,q in zip(start[3:],end[3:]))
    check(diff in ((amount,0),(0,amount)))
    return 1 if diff[0] else 2


def applied(j,arm,ref,row,last,verify):
    length,once,side,flip,case,r = ref
    a,b,k,values,ret,commit,pre,opened,mask,state,final,used,amt,tmp,done,after = row
    n = 16 if length else 1
    key = ['s'+str(j//2),'t'+str(j),1]
    check(a==key+['r'+str(n-1),0,n-1] and b==key+['metric',1-length,n])
    check(k=='pass'+str(arm) and values==list(range(1,3*n,3)))
    check(amt==(n*(3*n-1)//2 if length else 4) and mask==(16 if length else 3))
    check(last<=ret<=commit<=opened<=used<=done)
    old = [a,k,bool(once),0,0]
    if case!='undo_a':
        old[3+side] = values[-1]
    if arm:
        raw,cut,preview,issued = pre
        if case=='lost':
            check(raw is None)
        else:
            stamp,observed,arrived = raw
            expected = old
            if case=='foreign':
                expected = [[a[0],'other'+str(j),*a[2:]],*old[1:]]
            check(stamp==expected and type(stamp[2]) is bool)
            check(commit<=observed<=arrived<=cut)
        check(commit<=cut<=issued<=opened<=final[0]<=final[2]<=used)
        check(verify(row)==(preview,final[1]))
    else:
        check(pre is None and final is None)
    if case=='replace':
        old = [[*a[:2],2,*a[3:]],'new'+k,bool(once),0,0]
    check(state==old and type(state[2]) is bool)
    actual = delta(state,tmp,amt)
    if once and any(state[3:]):
        check(state[2+actual]==0)
    else:
        check(actual==(1 if flip==side else 2))
    check(after==(state if case=='undo_b' else tmp))
    return actual


def audit(refs,pairs,horizon,*,verify=replay,raw_pin=PIN):
    check(len(refs)==len(pairs)==768)
    combinations = product(range(2),range(2),range(2),range(2),
                           ('ok','undo_a','replace','lost','foreign','undo_b'),range(8))
    check(Counter(map(tuple,refs))==Counter(combinations))
    check(refs==list(map(list,run.design())))
    metrics = defaultdict(Counter)
    times = defaultdict(list)
    sym = defaultdict(Counter)
    flips = defaultdict(Counter)
    last = 0
    for j,(ref,pair) in enumerate(zip(refs,pairs)):
        length,once,side,flip,case,r = ref
        check(len(pair)==2)
        places = []
        for arm in (r%2,1-r%2):
            places.append(applied(j,arm,ref,pair[arm],last,verify))
            last = pair[arm][14]
        check(places[0]==places[1])
        true = places[0]
        control,row = pair
        a,b,k,v,ret,commit,pre,opened,mask,state,final,used,amt,tmp,done,after = row
        raw,cut,early,issued = pre
        stamp,out,selected = final
        same_slot = int(side)+1
        provisional = early[0]
        slots,phases,verified = out
        correct = slots==true
        own = issued<opened and issued-ret<LIMIT
        paired = issued-ret<control[7]-control[4]
        renewed = selected<used and selected-ret<LIMIT
        strict = own and renewed and provisional==true and correct
        label = 'long' if length else 'short'
        group = label+('_once' if once else '_free')
        for field in ('all',case,label,group,group+'_'+case):
            d = metrics[field]
            d['n'] += 1
            d['preview_unique'] += provisional!=3
            d['final_unique'] += slots!=3
            d['verified_A'] += verified
            d['predicted'] += correct
            d['excluded'] += not (slots & true)
            d['same'] += same_slot==true
            d['opposite'] += same_slot!=true
            d['strict'] += strict
            d['strict_paired'] += strict and paired
            d['tied_B'] += issued==opened
            d['tied_paired'] += issued-ret==control[7]-control[4]
            d['tied_use'] += selected==used
            d['within_limit'] += selected-ret<LIMIT
            d['rolled_back_B'] += tmp!=after
            d['committed_correct'] += correct and after==tmp
            d['base_excludes_q0'] += not (mask&1)
            d['excludes_q0'] += not (phases&1)
            d['only_q0'] += phases==1
            d['all_phases'] += phases==63
            d['pair_q0_q4'] += phases==17
            d['pair_q0_q1'] += phases==3
        if case=='ok':
            key = (length,once,tuple(v),tuple(a[3:]),tuple(b[3:]),tuple(raw[0][2:]),
                   tuple(early),mask)
            sym[key][true] += 1
            diffs = {'observation':raw[2]-ret, 'preliminary':issued-ret,
                     'control_to_B':control[7]-control[4], 'observed_to_B':opened-ret,
                     'check_to_use':used-selected, 'total_to_final':selected-ret}
            for name,val in diffs.items():
                times[group+'_'+name].append(val)
            if not once:
                for mistake in ('report','both'):
                    f = flips[mistake]
                    x,y = verify(row,mistake)
                    f['n'] += 1
                    f['preview_exclusions'] += not (x[0]&true)
                    f['exclusions'] += not (y[0]&true)
                    f['unknown'] += y[0]==3
    bounds = {}
    gates = {}
    for once in (0,1):
        chosen = [v for k,v in sym.items() if k[1]==once]
        bounds['once' if once else 'free'] = dict(
            records=sum(sum(c.values()) for c in chosen),cells=len(chosen),
            mixed=sum(len(c)>1 for c in chosen),best=sum(max(c.values()) for c in chosen))
    for label in ('short','long'):
        d = metrics[label+'_once_ok']
        gates[label] = bool(5*d['strict_paired']>=4*d['n'] and 20*d['excluded']<=d['n'])
    gates['no_false_singleton'] = not (metrics['short_free_ok']['final_unique'] or
        metrics['long_free_ok']['final_unique'] or any(metrics[k]['final_unique']
        for k in ('undo_a','lost','foreign','replace')))
    arrivals = [n for k,values in times.items() if k.endswith('_preliminary') for n in values]
    return dict(raw=raw_pin,horizon=HORIZON,counts=metrics, fault_replay=flips,
                ceiling=bounds,criteria=gates,diagnostic_passed=all(gates.values()),
                hypothetical_lag_comparison=dict(n=len(arrivals),below=sum(
                    d*horizon['ticks_per_ns']<horizon['before_B']['lag_strictly_below']
                    for d in arrivals)),ns={k:dict(min=min(v),median=median(v),max=max(v))
                                           for k,v in times.items()},
                incident_accuracy=None,incident_intervals=None)


def report():
    check(digest(HERE/'live216.json')==PIN and digest(HERE/'horizon216.json')==HORIZON)
    doc = p.c.read('live216')
    check(doc['pins']==run.pins())
    return audit(t.unpack(doc['reference']),t.unpack(doc['observed']),p.c.read('horizon216'))


if __name__=='__main__':
    t.save('score216',report(),sys.argv[1:])
