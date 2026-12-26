"""Cross-check real consumer buckets against the independently sealed phase forecasts."""
from collections import defaultdict, Counter
from pathlib import Path
import sys
import live208b as u
import score206 as old
from live208b import v, t, p, digest, check, HERE, LIMIT

CAPTURE = '03a1a14bd90892b61c0252b3f22cbff8b672f81d9e7670f5620fabc6171eedb7'
ARMS = ('control','parallel','early')
CLOCKS = ('ready','selected','used','end','end_minus_control','selection_minus_control_use','issued','sampled')


def ledger(masks,size):
    want = {}
    for j,k in enumerate(masks):
        row = want.setdefault(str(k),[0,0])
        row[0] += 1
        row[1] += (2*j+1+size)*size//2
    return want


def reconstruct(group,job,g):
    check(len(group)==21 and all(type(x) is int for x in group))
    row = {}
    for i,arm in enumerate(u.ORDERS[(job+g)%6]):
        issued,ready,sampled,selected,used,end,available = group[7*i:7*i+7]
        check(0<=ready<=sampled<=selected<=used<=end and issued>=0)
        check(available in (0,1) and (not available or issued<=sampled))
        if arm=='early':
            check(issued<=ready)
        if arm=='control':
            check(issued==available==0)
        row[arm] = (ready,selected,used,end,bool(available and sampled<LIMIT),issued,sampled)
    return row


def joined(row,groups,job,forecast,size):
    n = len(forecast)
    check(row['forecast']==v.m.p.coded(forecast))
    selected = defaultdict(list)
    windows = defaultdict(list)
    clocks = defaultdict(list)
    for g,((_,batch),record) in enumerate(zip(groups,t.unpack(row['trace']),strict=True)):
        table = reconstruct(record,job,g)
        _,_,use0,end0,_,_,_ = table['control']
        for arm,(ready,choice,use,end,ok,issued,sampled) in table.items():
            clocks[arm].append((ready,choice,use,end,end-end0,choice-use0,issued,sampled))
            check(not ok or use<LIMIT)
            for i,_,_ in batch:
                check(i==len(selected[arm]))
                selected[arm].append(forecast[i] if ok else u.ALL)
                windows[arm].append((ok,choice<use and choice<LIMIT,choice<use0))
    check(set(row['ledger'])==set(row['applied'])==set(ARMS))
    for arm,masks in selected.items():
        check(len(masks)==n and row['applied'][arm]==v.m.p.coded(masks)
              and row['ledger'][arm]==ledger(masks,size))
    return selected,windows,clocks


def score(masks,windows,forecast,refs,first,pairs):
    out = defaultdict(Counter)
    ok = []
    strict = []
    for i,(mask,(seen,in_time,before),sent,ref) in enumerate(
            zip(masks,windows,forecast,refs,strict=True)):
        bit = 1<<ref[3]
        hit = seen and in_time and mask==bit
        ok.append(hit)
        strict.append(hit and before)
        for tag in ('all',f'q{ref[3]}',*([f'first_q{ref[3]}'] if i in first else [])):
            out[tag].update(n=1,selected=int(seen),issued_correct=int(sent==bit),
                            issued_excluded=int(not sent&bit),correct=int(hit),
                            strict=int(hit and before),excluded=int(not mask&bit),
                            uncertain=int(mask.bit_count()!=1),late_correct=int(mask==bit and not hit))
    for phase,x,y,_ in pairs:
        for tag in ('pairs',f'pair_q{phase}'):
            out[tag].update(n=1,correct=int(ok[x] and ok[y]),strict=int(strict[x] and strict[y]))
    return out


def meets(d):
    return int(5*d['correct']>=4*d['n'] and 20*d['excluded']<=d['n'])


def run(root):
    check(digest(HERE/'live208b.json')==CAPTURE and digest(HERE/'sealed206.json')==t.FROZEN)
    captured = p.c.read('live208b')
    check(captured['pins']==u.pins())
    frozen = p.c.read('sealed206')['jobs']
    rows = captured['records']
    counts = defaultdict(lambda:defaultdict(Counter))
    by_run = {}
    timings = defaultdict(list)
    job = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        refs = old.prior.b.reference(rec)
        first = old.prior.b.firsts(rec,refs)
        pairs,_ = old.prior.b.groups(refs)
        for mode in v.MODES:
            for size,case in u.CONDITIONS:
                key = f'{mode}/{i}/{case}'
                name = f'{key}/{size}'
                truthfree = old.predictions(frozen[key],len(refs))
                chosen,w,clock = joined(rows.pop(name),groups,job,truthfree,size)
                job += 1
                for arm in ARMS:
                    tag = f'{mode}/{case}/{size}/{arm}'
                    timings[tag].extend(clock[arm])
                    if arm=='control':
                        continue
                    local = score(chosen[arm],w[arm],truthfree,refs,first,pairs)
                    for category,d in local.items():
                        if category.startswith('q'):
                            d.update(runs=1,pass_runs=meets(d))
                        counts[tag][category].update(d)
                    by_run[name+'/'+arm] = {k:d for k,d in local.items() if not k.startswith('pair_q')}
    check(job==96 and not rows)
    for tag,totals in counts.items():
        check(totals['all']['n']==6088 and totals['pairs']['n']==524 and
              totals['first_q1']['n']==28 and len(timings[tag])==5120)
        for q in range(6):
            d = totals['q'+str(q)]
            d.update(passes=meets(d))
    clocks = {k:dict(zip(CLOCKS,map(old.summary,zip(*samples,strict=True)),strict=True))
              for k,samples in timings.items()}
    return dict(capture=CAPTURE,counts=counts,by_run=by_run,group_ns=clocks,
                real_incident=None,actual_resource_intervention=None)


if __name__=='__main__':
    t.save('score208b',run(Path(sys.argv[1])),sys.argv[2:])
