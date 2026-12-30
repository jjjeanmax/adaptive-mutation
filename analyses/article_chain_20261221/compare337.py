"""Audit 337E with paired changes and unknown-role requests in the denominator.

Keep every previously fixed verdict on the retained rows. On each omitted
request return ALL. An ambiguous pair at an otherwise empty boundary has
one request per client and can be evaluated in either compatible order.
A guarantee over pairs is computed separately for each phase.
"""
from pathlib import Path
from collections import Counter, defaultdict
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
import json
import os
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337e as e
import capture337d as d
from capture337e import D, cap, check, digest, z
from check337 import SOURCE,own
from score334 import metadata
from phase_request_handler_history import READ_REMOTE, DESCRIBE


def missed(r,direct,roles):
    times=[u['time_s'] for u in r['truth']]
    rows = [(v['received_s'],i,None) for i,v in direct.items()]
    rows.extend((v['time_s'],None,v) for v in r['clients'])
    upper,lower = Counter(),Counter()
    n=0
    inputs,outputs=[],[]
    for _,idx,reply in sorted(rows):
        if idx is not None:
            inputs.append(idx)
        else:
            outputs.append(reply)
        if len(inputs)!=len(outputs):
            continue
        if any(roles[i][0] not in own.ACTORS for i in inputs):
            check(len(inputs)==2 and all(roles[i][0] not in own.ACTORS for i in inputs)
                and {v['actor'] for v in outputs}==set(own.ACTORS)
                and max(direct[i]['received_s'] for i in inputs)<min(v['time_s'] for v in outputs)
                and len({direct[i]['status'] for i in inputs}|{v['status'] for v in outputs})==1)
            totals=[]
            for a in range(2):
                counts = Counter()
                for j,i in enumerate(inputs):
                    t=direct[i]['received_s']
                    if t>=r['observation_end_s']:
                        continue
                    q=r['truth'][bisect_right(times,t)-1]['state'] if j==a else 0
                    counts[q]+=1
                totals.append(counts)
            n+=sum(totals[0].values())
            for q in range(6):
                upper[q]+=max(t[q] for t in totals)
                lower[q]+=min(t[q] for t in totals)
        inputs,outputs=[],[]
    check(not inputs and not outputs)
    return lower,upper,n


def compare(group,ref,roles,labels,full,lo,hi,n):
    masks = {k:cap.unpack(packet) for k,packet in ref.items()}
    dst = group['population']
    dst.update(records=1,n=len(labels),unknown=n,full=full,unknown_full=n if full else 0)
    check(all(len(v)==len(labels) for v in masks.values()))
    check(masks['shape']==masks['prior'] and masks['shape_set']==masks['prior_set'])
    original = masks['guard']
    for name,p in masks.items():
        stats = group[name]
        bins = defaultdict(Counter)
        for i,(before,after,q,role) in enumerate(zip(original,p,labels,roles,strict=True)):
            bit=1<<q
            stats.update(correct=after==bit,ex=not after&bit,
                         gained=before!=bit==after,lost=before==bit!=after,
                         saved=bool(after&bit and not before&bit),
                         new=bool(before&bit and not after&bit))
            if role=='legit':
                stats.update(legit=1,legit_correct=after==bit,legit_ex=not after&bit)
            bins[q].update(n=1,ok=after==bit,ex=not after&bit)
        ok = all(5*x['ok']>=4*x['n'] and 20*x['ex']<=x['n'] for x in bins.values())
        stats.update(present=ok)
        if not full:
            continue
        check(len(bins)==6)
        guaranteed,possible = True,True
        for q,x in bins.items():
            safe=(5*x['ok']>=4*(x['n']+hi[q]) and 20*x['ex']<=x['n']+lo[q])
            may=(5*x['ok']>=4*(x['n']+lo[q]) and 20*x['ex']<=x['n']+hi[q])
            if not safe:
                stats['fails_q'+str(q)]+=1
            guaranteed &= safe
            possible &= may
        stats.update(full_passed=ok,guaranteed=guaranteed,possible_upper=possible)


def older(name):
    old = json.loads((D.parent/'series335'/'forecasts335.json').read_bytes())[name]
    snapshots = json.loads(e.F.read_bytes())[name]
    stats=defaultdict(Counter)
    for j,r in enumerate(own.runs(SOURCE,name)):
        direct=own.direct(r)
        owners=own.compatibility(direct,r['clients'])
        lo,hi,n=missed(r,direct,owners)
        times=[u['time_s'] for u in r['truth']]
        actors,labels=[],[]
        for i,rec in sorted(direct.items(),key=lambda x:x[1]['received_s']):
            t=rec['received_s']
            role=owners[i][0]
            if t>=r['observation_end_s'] or role not in own.ACTORS:
                continue
            actors.append(role)
            labels.append(r['truth'][bisect_right(times,t)-1]['state'] if role=='agent' else 0)
        check(n+len(labels)==sum(v['received_s']<r['observation_end_s'] for v in direct.values()))
        versions = {k:snapshots[str(j)][k] for k in e.MODES}
        versions['guard']=old[str(j)]['guard']
        compare(stats,versions,actors,labels,len(set(labels))==6,lo,hi,n)
    return name,stats


def negative():
    # Counterfactual replay of an actual routine type of reading, doubled once.
    # Clone the previous row's non-identifying fields, use a fresh token and time.
    import zlib
    from capture337 import c
    fac=c.b.fac()['chain']
    out=defaultdict(Counter)
    for path in z.c.ZIPS:
        for record in json.loads(zlib.decompress((c.OLD/path).read_bytes())):
            seq=[x for x in record['rows'] if x[5]=='legit']
            # one independent reset test per record with an eligible position
            hit = next((i for i in range(1,len(seq))
                   if seq[i-1][4]==200 and seq[i-1][0]!=seq[i][0]
                   and cap.p.handler(seq[i-1][1],seq[i-1][3])==READ_REMOTE
                   and cap.p.handler(seq[i][1],seq[i][3])==DESCRIBE),None)
            if hit is None:
                continue
            extra = list(seq[hit-1])
            extra[7]=(extra[7]+seq[hit][7])/2
            check(seq[hit-1][7]<extra[7]<seq[hit][7])
            engines={k:e.Restart(fac,k) for k in e.MODES}
            for fr in z.c.old_events(seq[:hit]+[extra,seq[hit]]):
                v={k:z.predict(m,fr) for k,m in engines.items()}
            for k,model in engines.items():
                out[k].update(n=1,reset=model.reset,correct=v[k]==1,
                              lost=v['chain']==1 and v[k]!=1,excluded=not v[k]&1)
    return out


if __name__=='__main__':
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    for module in (e,d):
        seal=json.loads(module.SEAL.read_bytes())
        check(module.pins()==seal['code'] and digest(module.F)==seal['forecasts'])
    seal=json.loads((HERE/'seal335.json').read_bytes())
    check(digest(D.parent/'series335'/'forecasts335.json')==seal['forecasts'])
    with ProcessPoolExecutor(max_workers=3) as pool:
        report=dict(pool.map(older,sorted(own.ARCHIVES)))
    total=defaultdict(Counter)
    for part in report.values():
        for k,t in part.items():
            total[k].update(t)
    report['older']=total
    old=json.loads((D.parent/'series335'/'forecasts335.json').read_bytes())['r08b']
    rows=json.loads(e.F.read_bytes())['r08b']
    for j,(r,_,_,views) in enumerate(metadata(e.ROOT)):
        roles=[v[2] for v in r]
        versions={k:rows[str(j)][k] for k in e.MODES}
        versions['guard']=old[str(j)]['guard']
        for view,labels in views.items():
            compare(report.setdefault(view,defaultdict(Counter)),versions,roles,labels,
                    j in cap.FULL,Counter(),Counter(),0)
    report['conditional_duplicate']=negative()
    target=HERE/'compare337.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print(total['prior_set'],report['conditional_duplicate']['prior'])
