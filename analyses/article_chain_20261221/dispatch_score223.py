"""Audit dispatch-to-write repetitions against fixed intake outputs and archive labels."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import dispatch223 as s
from dispatch223 import HERE, a, t, f, verify_or_write, check, GAP
from score223 import decode, percentile2

LOCK = 'b33ec5beb00d39522e1595640515d4b58726f2e9a95877608fd3b2e7d0339fae'


def unpack(frame, old, arm):
    n,digest,payload = frame
    raw = zlib.decompress(b64decode(payload,validate=True))
    check(a.pin(raw)==digest)
    rows = json.loads(raw)
    check(n==len(rows)==len(old))
    for (lanes,batch,ans,times,size,total),mask in zip(rows,old,strict=True):
        check(lanes in (1,2) and batch>=1)
        check(tuple(ans)==((63,63) if arm=='control' else mask[:2]))
        check(len(times)==6 and times==sorted(times) and times[0]>=0)
        check((size,total)==(315,46566))
    return rows


def sealed():
    d = json.loads(s.DATA.read_bytes())
    check(verify_or_write(s.DATA,d,False)==LOCK and s.pins()==d['pins'])
    check(d['times']==list(s.TIMES) and d['corporate'] is None)
    old = t.sealed()
    check(len(d['jobs'])==144)
    result = {}
    for key,job in old['jobs'].items():
        prior = decode(job)
        for rep in range(2):
            for arm in t.WAYS:
                k = f'{key}/{rep}/{arm}'
                result[k] = unpack(d['jobs'][k],prior,arm)
    return result


def gates(times, control, earliest):
    choice,use,end = times[-3:]
    timely = choice<use<end<GAP
    return timely, timely and choice<earliest, timely and end<control


def audit(root):
    jobs = sealed()
    cells = defaultdict(Counter)
    stamps = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,_ = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            sizes = {}
            for tick,groups,_ in s.feed(f.m.incoming(rec),mode,i):
                for group in groups:
                    for token,*_ in group:
                        check(int(token) not in sizes)
                        sizes[int(token)] = (sum(bool(g) for g in groups),len(group))
            check(len(refs)==len(sizes))
            for rep in range(2):
                run = {arm:jobs[f'{i}/{mode}/{rep}/{arm}'] for arm in t.WAYS}
                check(all(len(rows)==len(refs) for rows in run.values()))
                flags = {}
                for n,ref in enumerate(refs):
                    q = ref[3]
                    control = run['control'][n][3][4]
                    earliest = min(rows[n][3][4] for rows in run.values())
                    for arm,rows in run.items():
                        lanes,batch,ans,times,_,_ = rows[n]
                        check(sizes[n]==(lanes,batch))
                        prefix = f'{mode}/{rep}/{arm}'
                        for label,value in zip(s.TIMES,times,strict=True):
                            stamps[prefix+'/'+label].append(value)
                        stamps[prefix+'/use_shift'].append(times[4]-control)
                        cells[prefix].update(n=1,late=int(times[-1]>=GAP),
                                             shifted=int(times[4]>control))
                        if arm=='control':
                            continue
                        tests = gates(times,control,earliest)
                        for cut,mask in zip(t.frozen.CUTS,ans,strict=True):
                            key = prefix+'/'+cut
                            ok = mask==1<<q
                            hit = tuple(int(ok and gate) for gate in tests)
                            flags[key,n] = hit
                            for group in ('all',f'q{q}',f'lanes{lanes}/batch{batch}'):
                                cells[key+'/'+group].update(n=1,correct=int(ok),
                                    excluded=int(not mask & (1<<q)),
                                    uncertain=int(mask.bit_count()>1),
                                    own=hit[0],common=hit[1],complete=hit[2])
                for arm in t.WAYS[1:]:
                    for cut in t.frozen.CUTS:
                        key = f'{mode}/{rep}/{arm}/{cut}'
                        for _,left,right,_ in pairs:
                            hits = [flags[key,n] for n in (left,right)]
                            both = [int(all(x)) for x in zip(*hits,strict=True)]
                            cells[key+'/pairs'].update(n=1,own=both[0],common=both[1],
                                                       complete=both[2])
    return dict(cells=dict(cells),twice_ns={k:[percentile2(v,p) for p in (50,95)]
                for k,v in stamps.items()},lock=LOCK,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'dispatch_score223.json',result,len(sys.argv)==3))
