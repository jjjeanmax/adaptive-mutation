"""Validate dispatch, actual application, whole-group overhead and paired differences."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live209 as live
import score208b as prior
from live209 import t, p, v, digest, check, HERE
from score208b import LIMIT, old

PIN = '044ca378a347eb1c6c52aeeaeba80ff5260e2c582f443e66e0c05601d0b05621'
METRICS = ('dispatch','issued','compute','sent','close','total','ready',
           'sampled','chosen','used','end','end_minus_control','selection_minus_control_use')


def parse(raw,job,g):
    check(len(raw)==31 and all(type(x) is int for x in raw) and raw[-1] in (0,1))
    row = {}
    for i,slot in enumerate(live.u.ORDERS[(job+g)%6]):
        d,f,s,c,r,h,a,b,e,ok = raw[10*i:10*i+10]
        check(0<=d<=f<=s<=c and 0<=r<=h<=a<=b<=e and ok in (0,1))
        if slot=='control':
            check(d==f==s==c and not ok)
        if ok:
            check(f<=h and b<LIMIT)
        row[slot] = (d,f,f-d,s,c-s,c,r,h,a,b,e,ok)
    return row


def join(row,groups,job,forecast,prepared):
    check(row['forecast']==v.m.p.coded(forecast))
    selected = defaultdict(list)
    windows = defaultdict(list)
    times = defaultdict(list)
    flag = []
    for g,((_,batch),record) in enumerate(zip(groups,t.unpack(row['trace']),strict=True)):
        table = parse(record,job,g)
        use0,end0 = table['control'][9:11]
        flag.append(record[-1])
        check(not flag[-1] or len(batch)==1)
        for slot,ms in table.items():
            ready,sampled,chosen,use,end,ok = ms[6:]
            for tag in ('all','fast' if flag[-1] else 'fallback'):
                times[slot,tag].append((*ms[:-1],end-end0,chosen-use0))
            for i,_,_ in batch:
                check(i==len(selected[slot]))
                selected[slot].append(forecast[i] if ok else 63)
                windows[slot].append((bool(ok),chosen<use and chosen<LIMIT,chosen<use0))
    check(sum(flag)==prepared and set(row['ledger'])==set(row['applied'])==set(live.SLOTS))
    for k,masks in selected.items():
        check(len(masks)==len(forecast) and v.m.p.coded(masks)==row['applied'][k]
              and row['ledger'][k]==prior.ledger(masks,live.SIZE))
    return selected,windows,times


def compare(chosen,windows,refs):
    both = Counter()
    for i,z in enumerate(refs):
        def event(k):
            ok,on_time,control = windows[k][i]
            hit = ok and on_time and chosen[k][i]==1<<z[3]
            return ok,hit,hit and control
        for tag,x,y in zip(('seen','correct','strict'),event('parallel'),event('early'),strict=True):
            both[tag+('/both' if x and y else '/lost' if x else '/gained' if y else '/neither')] += 1
    return both


def run(root):
    check(digest(HERE/'live209.json')==PIN and digest(HERE/'sealed206.json')==t.FROZEN)
    captured = p.c.read('live209')
    check(captured['slots']==live.SLOTS and captured['pins']==live.pins())
    frozen = p.c.read('sealed206')['jobs']
    validation = p.c.read('sealed209')
    check(validation['pins']==live.c.pins() and set(validation['records'])==set(frozen))
    rows = captured['records']
    counts = defaultdict(lambda:defaultdict(Counter))
    by_run = {}
    paired = defaultdict(Counter)
    timings = defaultdict(list)
    job = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        refs = old.prior.b.reference(rec)
        first = old.prior.b.firsts(rec,refs)
        pairs,_ = old.prior.b.groups(refs)
        for mode in v.MODES:
            key = f'{mode}/{i}/pair'
            truthfree = old.predictions(frozen[key],len(refs))
            ready = validation['records'][key]['prepared']
            chosen,w,clock = join(rows.pop(key),groups,job,truthfree,ready)
            job += 1
            paired[mode].update(compare(chosen,w,refs))
            for (slot,part),values in clock.items():
                timings[f'{mode}/{live.SLOTS[slot]}/{part}'].extend(values)
            for slot in ('parallel','early'):
                arm = live.SLOTS[slot]
                local = prior.score(chosen[slot],w[slot],truthfree,refs,first,pairs)
                for category,d in local.items():
                    if category.startswith('q'):
                        d.update(runs=1,pass_runs=prior.meets(d))
                    counts[mode+'/'+arm][category].update(d)
                by_run[key+'/'+arm] = {k:d for k,d in local.items() if not k.startswith('pair_q')}
    check(job==24 and not rows)
    for tag,totals in counts.items():
        check(totals['all']['n']==6088 and totals['pairs']['n']==524 and
              totals['first_q1']['n']==28 and len(timings[tag+'/all'])==5120)
        for q in range(6):
            d = totals['q'+str(q)]
            d.update(passes=prior.meets(d))
    clocks = {k:dict(zip(METRICS,map(old.summary,zip(*samples,strict=True)),strict=True))
              for k,samples in timings.items()}
    useful = {}
    for mode in v.MODES:
        a,b = (mode+'/'+arm for arm in ('original','prepared'))
        x,y = clocks[a+'/all'],clocks[b+'/all']
        for field,label in (('selected','seen'),('correct','correct'),('strict','strict')):
            both = paired[mode]
            check(counts[a]['all'][field]==both[label+'/both']+both[label+'/lost'])
            check(counts[b]['all'][field]==both[label+'/both']+both[label+'/gained'])
        useful[mode] = dict(
            improved=all(y['issued'][k]<x['issued'][k] for k in ('median','p95')) and
                     all(counts[b]['all'][k]>counts[a]['all'][k] for k in ('selected','correct')),
            preparation_over_ten_percent=10*y['close']['median']>11*x['close']['median'],
            total_over_ten_percent=10*y['total']['median']>11*x['total']['median'])
    return dict(capture=PIN,counts=counts,by_run=by_run,paired=paired,group_ns=clocks,
                comparison=useful,corporate=None,defensive_effect=None)


if __name__=='__main__':
    t.save('score209',run(Path(sys.argv[1])),sys.argv[2:])
