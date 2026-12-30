"""Paired audit of first loss, binding time and nominal transition coverage.

Independent receipt/role timing from the original client logs. Actor
resolution is a lower bound for this matching rule only, not a timestamp
of a live verdict. This audit reads sealed predictions. It trains nothing.
"""
from pathlib import Path
import json
import sys
from collections import Counter, defaultdict
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
from math import ceil
import os

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import check337 as verify
from check337 import SOURCE,own
import capture337b as b
from capture337b import a,c,check,digest,cap,z,D
from score334 import metadata


def times(name):
    archive = json.loads(c.b.F.read_bytes())[name]
    report = defaultdict(Counter)
    waits = []
    for j,r in enumerate(own.runs(SOURCE,name)):
        direct = own.direct(r)
        owners = own.compatibility(direct,r['clients'])
        calls = {actor:[v['time_s'] for v in r['clients'] if v['actor']==actor]
                 for actor in own.ACTORS}
        truth = r['truth']
        labels = [v['state'] for v in truth]
        edges = [v['time_s'] for v in truth]+[r['observation_end_s']]
        included = []
        masks = cap.unpack(archive[str(j)]['chain'])
        per = defaultdict(list)
        count = report['binding']
        roles = Counter()
        for idx,e in sorted(direct.items(),key=lambda entry:entry[1]['received_s']):
            t = e['received_s']
            if t>=edges[-1]:
                continue
            actor,u = owners[idx]
            if actor not in own.ACTORS:
                count['ambiguous']+=1
                continue
            check(u>t)
            v = calls[actor][bisect_right(calls[actor],t)]
            prior = max(u,roles[actor])
            roles[actor] = prior
            count.update(known=1,earlier_than_return=u<v,at_return=u==v,
                         later_than_return=u>v,after_window=u>=edges[-1],
                         over250ms=u-t>=0.25)
            waits.append(round((u-t)*1e9))
            k = bisect_right(edges,t)-1
            q = labels[k] if actor=='agent' else 0
            verdict = masks[len(included)]
            included.append(q)
            if actor=='agent':
                per[k].append((t,u,prior,verdict))
            report[actor]['rows']+=1
        check(len(included)==len(masks))
        full = len(set(included))==6
        count.update(records=1,full=full)
        for k,q in enumerate(labels):
            if k==0 or edges[k]>=edges[-1] or q==labels[k-1]:
                continue
            start = edges[k]
            end = min(start+0.250,edges[k+1],edges[-1])
            seq = per[k]
            seen = [i for i in seq if i[0]<end]
            linked = [i for i in seen if i[1]<end]
            history = [i for i in linked if i[2]<end]
            for group in ('all','full') if full else ('all',):
                row = report[group+'/q'+str(q)]
                row.update(n=1,short=end<start+0.250,
                      arrived=bool(seen),bound=bool(linked),history=bool(history),
                      early=any(i[3]==1<<q for i in seen),
                      eligible=any(i[3]==1<<q for i in history),
                      first_correct=bool(seq and seq[0][3]==1<<q),
                      first_available=bool(seq and seq[0][2]<end and seq[0][3]==1<<q))
    return name,report,waits


def audit(rows,wide):
    summary = defaultdict(Counter)
    for name,pair,bounds in c.replays():
        group = name.split('/')[0]
        frames = list(z.c.old_events(z.inputs(pair[1])))
        j = next(idx for idx,f in enumerate(frames) if f[2] is not None)
        service = frames[j][0][1].service
        denies = sum(1 for f in frames[:j] if f[0][1].service==service and f[3]
                     and f[3][0].status==401)
        for loss in a.LOSS:
            h = name+'/'+loss
            r = rows['schedules'][h][1]
            base = cap.unpack(r['service'][0])
            linked = cap.unpack(r['matched'][0])
            guarded = cap.unpack(wide['schedules'][h][1])
            t = summary[group+'/'+loss]
            early = [i for i,(stamp,q,_) in enumerate(pair[1]) if q==1 and stamp<3000]
            t.update(records=1,open_after_denial=int(denies>0),
                   early_first_input=bool(early),three_before_limit=len(early)>=3,
                   matched_early=any(linked[i]==2 for i in early))
            if r['matched'][1]:
                first,reason = r['matched'][1][0]
                check(first>=2 and linked[:first]==base[:first])
                t.update(joins=1,third=int(first==2))
            for idx,((_,q,_),v,p,w) in enumerate(zip(pair[1],linked,base,guarded,strict=True)):
                if not v&(1<<q) and p&(1<<q):
                    check(q==2 and v==1 and idx==j and denies>0)
                    t.update(excluded=1,two=int(denies>=2),
                             earlier_q1_same=sum(u==2 and f[0][1].service==service
                                    for u,f in zip(linked[:j],frames[:j],strict=True))>0)
                if v!=w:
                    check(idx==j and q==2 and w==v|5)
                    t.update(widened=1,correct_lost=v==4)
    for i,(ref,edges,_,views) in enumerate(metadata(a.ROOT)):
        for mode in a.MULTI:
            h = f'{i}/{mode}'
            r = rows['records'][h]
            p = cap.unpack(r['service'][0])
            for method in ('matched','returned'):
                t = summary['records/'+mode+'/'+method]
                masks=cap.unpack(r[method][0])
                for j,(u,v,q,y) in enumerate(zip(p,masks,views['primary'],
                                                  views['ordered'],strict=True)):
                    if u==v:
                        continue
                    t.update(changed=1,prior_all=u==63,won=v==1<<q,
                             lost=u==1<<q,truth_shift=q!=y)
                    if u&(1<<q) and not v&(1<<q):
                        t.update(new=1,new_at_boundary=ref[j][5],
                                 new_prior_correct=v==1<<y,
                                 outside_role=ref[j][2]=='legit')
    return summary


if __name__=='__main__':
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    for module in (a,b):
        seal = json.loads(module.SEAL.read_bytes())
        check(module.pins()==seal['code'] and digest(module.F)==seal['forecasts'])
    report = audit(*[json.loads(m.F.read_bytes()) for m in (a,b)])
    with ProcessPoolExecutor(max_workers=3) as pool:
        parts = list(pool.map(times,sorted(own.ARCHIVES)))
    total = defaultdict(Counter)
    delays = []
    by_archive = {}
    for name,stats,t in parts:
        by_archive[name] = stats
        for key,row in stats.items():
            total[key].update(row)
        delays.extend(t)
    check(total['binding']['known']==len(delays)==269592)
    delays.sort()
    percentiles = {str(q):delays[ceil(q*len(delays)/100)-1] for q in (50,95,99,100)}
    out = dict(replay=report,timing=total,archives=by_archive,delay_ns=percentiles)
    target=HERE/'audit337.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(out,indent=2,sort_keys=True)+'\n')
    check(json.loads(target.read_bytes())==out)
    print(total['binding'],percentiles)
