"""Audit already captured decisions and local receipt times, then join labels."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live227 as live
import score226c as old
import reference_order146 as order
from live227 import HERE, check, t, f, c, a, ARMS, UNKNOWN

LOCK = '17f236b9f06c4b1c6d7e6dc1ac7adfb3463dfceb92760ad57cef39b277e0528a'
LIMIT = 250_000_000


def load():
    raw = (HERE/'records227.zb64').read_bytes()
    check(sha256(raw).hexdigest()==LOCK)
    d = json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    check(d['pins']==live.pins() and d['raw']==len(live.PAYLOAD)
          and d['payload']==sha256(live.PAYLOAD).hexdigest()
          and d['compressed']==len(zlib.compress(live.PAYLOAD)))
    return d


def timing(times,got,control):
    check(type(got) is bool and all(type(x) is int for x in times))
    sampled,entry,received,issued,ready,choice,use,end,arrival = times
    check(0<=sampled<=entry<=ready<=choice<=use<=end)
    check(sampled<received<=issued<=arrival)
    check(arrival==choice if got else arrival>=end)
    timely = got and arrival<use and end<LIMIT
    return (timely, timely and arrival<control)


def validate(d,root):
    _,jobs = c.s.verified()
    frozen,masks = c.capture(root)
    check(c.verify_or_write(c.FILE,frozen,False)==old.LOCK)
    runs = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(live.batches(rec,i,mode,jobs['jobs'][key]))
            for repeat in range(2):
                block = f'{key}/{repeat}'
                controls = d['records'][block+'/control'][0]
                for arm in ARMS:
                    log,bins = d['records'][block+'/'+arm]
                    totals = Counter()
                    out = []
                    for row,control,group in zip(log,controls,groups,strict=True):
                        sizes,got,answers,clocks = row
                        _,observed,_,lanes,_ = group
                        check(sizes==[lanes.count(0),lanes.count(1)])
                        timely,early = timing(clocks,got,control[3][6])
                        for q,lane,answer in zip(observed,lanes,answers,strict=True):
                            n = len(out)
                            check(q.request=='n'+str(n))
                            pair = tuple(answer)
                            ref = masks[key]['reference'][n]
                            base = masks[key]['full'][n]
                            check(len(pair)==2 and all(type(x) is int and 0<x<64 for x in pair))
                            if arm=='base':
                                check(pair==base)
                            elif arm=='queues':
                                check(all(x&y==x and y&z==y for x,y,z in zip(ref,pair,base,strict=True)))
                            else:
                                check(pair==UNKNOWN)
                            totals[lane,pair if got else UNKNOWN] += d['compressed']
                            cohort = 'single' if len(lanes)==1 else 'both' if all(sizes) else 'one'
                            out.append((pair,got,timely,early,cohort,
                                        q.claim!=q.endpoint,clocks))
                    check(bins==sorted([lane,*pair,m] for (lane,pair),m in totals.items()))
                    check(len(out)==len(masks[key]['full']))
                    runs[block+'/'+arm] = out
                for arm in ('base','queues'):
                    check([v[0] for v in runs[block+'/'+arm]]==
                          [v[0] for v in runs[key+'/0/'+arm]])
    check(set(runs)==set(d['records']) and len(runs)==144)
    return runs


def summary(xs):
    a = sorted(xs)
    check(a)
    return dict(n=len(a),maximum=a[-1],median2=a[len(a)//2]+a[(len(a)-1)//2],
                p95=a[(95*len(a)-1)//100])


def tally(y,mask,got,timely,early,edge):
    correct = mask==1<<y
    exclude = not mask & (1<<y)
    return dict(n=1,correct=int(correct),excluded=int(exclude),
                tied_excluded=int(edge and exclude),received=int(got),
                timely=int(timely and correct),common=int(early and correct),
                used_excluded=int(timely and exclude))


def grade(root,runs):
    order.provenance(root)
    stats = defaultdict(lambda:defaultdict(Counter))
    timing_ns = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        tags = order.ordering(rec)
        pairs,first = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            for repeat in range(2):
                for arm in ARMS:
                    k = f'{mode}/{repeat}/{arm}'
                    rows = runs[f'{i}/'+k]
                    for j,(row,ref,tag) in enumerate(zip(rows,refs,tags,strict=True)):
                        answers,got,timely,early,cohort,fault,ts = row
                        for name,index in [('entry',1),('worker',2),('issued',3),('use',6),('end',7)]:
                            timing_ns[k][name].append(ts[index])
                        if got:
                            timing_ns[k]['read'].append(ts[5])
                        if arm=='control':
                            continue
                        q = ref[3]
                        for index,cut in enumerate(t.frozen.CUTS):
                            table = stats[f'{k}/{cut}']
                            fields = tally(q,answers[index],got,timely,early,ref[5])
                            for group in ('all',f'q{q}',cohort,f'run_{i}'):
                                table[group].update(fields)
                            if fault:
                                table['conflicts'].update(fields)
                                table['conflicts_'+cohort].update(fields)
                            if j in first:
                                table['first'].update(fields)
                                table[f'first_q{q}'].update(fields)
                            alt = ref[4] if tag=='before' else q
                            other = tally(alt,answers[index],got,timely,early,ref[5])
                            table['ordered'].update(other)
                            table[f'ordered_q{alt}'].update(other)
                    if arm=='control':
                        continue
                    for y,l,r,_ in pairs:
                        check(refs[l][3]==0 and refs[r][3]==y)
                        for index,cut in enumerate(t.frozen.CUTS):
                            table = stats[f'{k}/{cut}']
                            both = rows[l][0][index]==1 and rows[r][0][index]==1<<y
                            for name in ('pairs',f'pairs_q{y}'):
                                table[name].update(n=1,correct=int(both),
                                    timely=int(both and rows[l][2] and rows[r][2]),
                                    common=int(both and rows[l][3] and rows[r][3]))
    for table in stats.values():
        check(table['all']['n']==table['ordered']['n']==6088 and table['pairs']['n']==524)
        check(table['conflicts']['n']==406 and table['first']['n']==93)
        for p in ('','ordered_'):
            for criterion in ('timely','common'):
                table[p+criterion+'_pass'] = [
                    y for y in range(6) if passed(table[f'{p}q{y}'],criterion)]
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),
        ordering=a.c.digest(Path(order.__file__)),corporate=None,original_delivery=None,
        stats=stats,request_weighted_ns={k:{field:summary(xs) for field,xs in cols.items()}
                                       for k,cols in timing_ns.items()})


def passed(cell,column):
    return 5*cell[column]>=4*cell['n']>0 and 20*cell['excluded']<=cell['n']


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    output = grade(root,validate(load(),root))
    print(c.verify_or_write(HERE/'score227.json',output,len(sys.argv)==3))
