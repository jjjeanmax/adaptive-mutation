"""Passive two-lane archive validation. All individual records stay in memory."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture383 import safe, ROOT, PINS, ref, digest, Observer, a, require, verify_or_write
from capture383 import model as fit
from channel368 import commit
from phase_request_graph402 import Training, Parallel, refine

ARMS=('plain','repeat','prev','flat','graph','loss','boundary','false_start','union','narrow')


def inputs(train):
    for path,pin in a.PINS.items():
        name=Path(path).stem
        if train and name=='r06':
            continue
        data=safe(a.BASE/path).read_bytes()
        require(sha256(data).hexdigest()==pin)
        part='train' if train else ('held_out_test' if name=='r06' else 'test')
        wanted={x['id']:x for x in json.loads(zlib.decompress(data)) if x['split']==part}
        lookup=Counter()
        subset=set()
        if name=='r06':
            for key,rec in wanted.items():
                group=rec['scenario'],rec['mode']
                lookup[group]+=1
                if lookup[group] in (1,18):
                    subset.add(key)
            require(len(subset)==24)
        fname,hashcode,n=PINS[name]
        seen=set()
        with safe(ROOT/fname).open('rb') as f:
            require(file_digest(f,'sha256').hexdigest()==hashcode)
            f.seek(0)
            with tarfile.open(fileobj=f, mode='r|gz') as arc:
                for m in arc:
                    if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                        continue
                    key=Path(m.name).stem
                    require(key not in seen)
                    seen.add(key)
                    if key in wanted:
                        row=json.load(arc.extractfile(m))
                        require(row['run_id']==key and row['split']==part)
                        yield name,key in subset,row,wanted[key]
        require(len(seen)==n and wanted.keys()<=seen)


def operation(e):
    return a.operation((e['target'],e['method'],None,e['path']))


def calls(row):
    return {i:e for i,e in ref.direct(row).items() if e['received_s']<row['observation_end_s']}


def openings(row):
    # The optional diagnostic receives timestamps of registration, never an end.
    return ([],[e['started_s'] for e in row.get('episodes',[])])


def training():
    t=Training()
    c=Counter()
    for name,_,row,rec in inputs(True):
        ev=ref.direct(row)
        links=ref.compatibility(ev,row['clients'])
        times=[e['time_s'] for e in row['truth']]
        starts=openings(row)
        returned=[[e['time_s'] for e in row['clients'] if e['actor']==role] for role in ref.ACTORS]
        c[name]+=1
        last=[None,None]
        rank=[-1,-1]
        marks=[-1.,-1.]
        matched=[]
        for i,e in sorted(calls(row).items(),key=lambda x:x[1]['received_s']):
            who=links[i][0]
            if who not in ref.ACTORS:
                c['ambiguous']+=1
                continue
            k=ref.ACTORS.index(who)
            at=e['received_s']
            n=bisect_right(returned[k],at)
            q=row['truth'][bisect_right(times,at)-1]['state'] if k else 0
            matched.append([e['target'],e['method'],None,e['path'],e['status'],who,q,at])
            item=q,operation(e),e['status']
            adjacent=rank[k]+1==n
            prev=last[k] if adjacent else None
            t.add(prev,item,initial=n==0)
            # Retain across-job edges for the variant without any boundary.
            if n>0 and bisect_right(starts[k],at)>bisect_right(starts[k],returned[k][n-1]):
                t.add(None,item,initial=True)
                c['starts']+=1
            require(at>marks[k] and rank[k]<n)
            c['skipped_edges']+=int(not adjacent)
            last[k],rank[k],marks[k]=item,n,at
        require(matched==[x[:2]+[None]+x[3:] for x in rec['rows']])
        c['used']+=len(matched)
    require(c['r04']==c['r05']==36)
    c.update(edges=len(t.edges),vertices=len(t.vertices))
    return t,c


def trace(row,params,g,flat):
    base=Observer(*params)
    machines=[Parallel(m) for m in (flat,g,g,g,g)]
    starts=openings(row)
    marks=[-1.,-1.]
    series=[(e['received_s'],i,e) for i,e in calls(row).items()]
    series.extend((c['time_s'],None,c) for c in row['clients']
                  if c['time_s']<row['observation_end_s'])
    series.sort(key=lambda t:t[0])
    out={}
    a_num=b_num=0
    stats=Counter()
    for stamp,i,e in series:
        t=round(stamp*1_000_000_000)
        if i is None:
            lane=ref.ACTORS.index(e['actor'])
            status=e['status']
            base.return_at(t,lane,status)
            for k,m in enumerate(machines):
                m.returned(lane,None if k==2 and b_num%32<4 else status)
            marks[lane]=stamp
            b_num+=1
            continue
        op=operation(e)
        prior=tuple(v.masks for v in base.issue_at(t,e['method'],op))
        reset=tuple(bisect_right(s,stamp)>bisect_right(s,prev)
                    for s,prev in zip(starts,marks,strict=True))
        plain,graph,loss,boundary,bad=(
            m.issue(op,starts=reset if k==3 else (op=='G',)*2 if k==4 else (False,False))
            for k,m in enumerate(machines))
        prev=prior[-1]
        joined=tuple(x|y for x,y in zip(prev,graph,strict=True))
        narrow=tuple(refine(x,y) if x and y else 0 for x,y in zip(prev,graph,strict=True))
        out[i]=(*prior,plain,graph,loss,boundary,bad,joined,narrow)
        require(len(out[i])==len(ARMS))
        stats.update(extra_sender=int(sum(bool(x) for x in loss)>sum(bool(x) for x in graph)),
                     different_union=int((loss[0]|loss[1])!=(graph[0]|graph[1])))
        code=e['status']
        base.observe(code)
        for k,m in enumerate(machines):
            m.observe(None if k==2 and a_num%32<4 else code)
        a_num+=1
    for name,m in zip(ARMS[3:8],machines,strict=True):
        stats[name+'_recover']=m.recovered
        stats[name+'_peak']=m.peak
    stats.update(returns=b_num,operations=a_num)
    return out,stats


def records():
    source,table=fit()
    require(digest([sorted((repr(k),v) for k,v in t.items()) for t in table])==
            json.loads((HERE/'seal369.json').read_bytes())['tables'])
    learner,c=training()
    g,flat=learner.freeze(),learner.freeze(phase_memory=False)
    print('training',dict(c),flush=True)
    total=Counter()
    seals=[]
    for name,sub,row,rec in inputs(False):
        out,bins=trace(row,(source,table),g,flat)
        for k,v in bins.items():
            total[k]=max(total[k],v) if k.endswith('_peak') else total[k]+v
        seals.append(digest((name,sub,rec['id'],out)))
        if len(seals)%60==0:
            print('Observed',len(seals),flush=True)
        yield name,sub,row,rec,out
    require(len(seals)==276)
    yield dict(forecasts=digest(seals),checks=total,training=c,records=len(seals))


def counterexample():
    t,_=training()
    def one(graph):
        s=Parallel(graph)
        out=[]
        for op in 'GGC':
            out.append(s.issue(op)[0])
            s.observe(200)
            s.returned(0,200)
        return out
    return dict(graph=one(t.freeze()),flat=one(t.freeze(phase_memory=False)))


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--score'],['--smoke']))
    if sys.argv[1:]==['--smoke']:
        print(counterexample())
        sys.exit()
    rows=list(records())
    summary=rows.pop()
    if sys.argv[1:]:
        require(json.loads((HERE/'seal402.json').read_bytes())['summary']==summary)
    else:
        commit([summary],dict(summary=summary),'seal402.json')
    from score402 import score
    result=score(rows,summary,ARMS)
    verify_or_write('results402.json',result)
    print(result['archives']['r06']['transition']['graph'])
