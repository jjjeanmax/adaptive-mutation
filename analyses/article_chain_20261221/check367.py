"""Only after a seal verify the archived labels and join the new local observations."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import file_digest
from pathlib import Path
import json
import tarfile

from anonymous365 import ref, ROOT, require, safe
from waiter367 import inputs, schedule, visibility, link, VIEWS, ARMS


def timelines(data):
    ids={rec['id'] for rec in data}
    file,pin,size=ref.ARCHIVES['r06']
    found={}
    with safe(ROOT/file).open('rb') as f:
        require(file_digest(f,'sha256').hexdigest()==pin)
        f.seek(0)
        seen=set()
        with tarfile.open(fileobj=f,mode='r:gz') as arc:
            for m in arc:
                if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                    continue
                key=Path(m.name).stem
                require(key not in seen)
                seen.add(key)
                if key in ids:
                    row=json.load(arc.extractfile(m))
                    require(row['run_id']==key)
                    found[key]=row['truth']
    require(set(found)==ids and len(seen)==size)
    return found


def references(rec,flip,lines,timeline,smoke):
    counts=Counter()
    truth={}
    buckets=defaultdict(lambda:[[],[]])
    times=[x['time_s'] for x in timeline]
    last={}
    for target,method,_,path,status,role,q,t in rec['rows']:
        lane=('legit','agent').index(role)
        k=lane^flip
        i=counts[k]
        counts[k]+=1
        if smoke and i>=len(lines[k]):
            continue
        r=bisect_right(times,t)-1
        require(r>=0)
        current=timeline[r]['state']
        require(type(q) is int and q in range(6) and q==(current if lane else 0))
        changed=k in last and last[k]!=q
        last[k]=q
        tags=['all',f'q{q}','routine' if not lane else 'preparation' if not q else 'incident']
        if changed:
            tags.extend(['transition',f'into_q{q}'])
        if i==0:
            tags.append('first')
        truth[k,i]=q,tags
        if current:
            buckets[r,target,method,path][lane].append((k,i))
    pairs=[(l,r) for x,y in buckets.values() for l,r in zip(x,y)]
    require(len({i for pair in pairs for i in pair})==2*len(pairs))
    require(len(truth)==sum(map(len,lines)))
    return truth,pairs


def percentiles(ns):
    v=sorted(ns)
    return dict(n=len(v),median=v[(len(v)-1)//2],p95=v[(95*len(v)-1)//100])


def score(rows,data,smoke):
    times=timelines(data)
    live,loss,paired,clock,records=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter),defaultdict(list),defaultdict(Counter)
    bind=Counter()
    for j,(rec,row) in enumerate(zip(data,rows,strict=True)):
        lines=inputs(rec,row['flip'])
        if smoke:
            lines=[v[:36] for v in lines]
        group='paired' if len(lines)>1 else 'single'
        order=schedule(lines,j)
        truth,pairs=references(rec,row['flip'],lines,times[rec['id']],smoke)
        outputs={name:link(*row['live'][name],lines,order) for name in ARMS}
        control=outputs['control']
        bind.update(blocks=1,unknown_original=rec['miss'],calls=len(truth),pairs=len(pairs))
        for name in ARMS:
            records[name].update(n=1,first=int(row['order'][0]==name))
            for (k,i),(p,start,end) in outputs[name].items():
                require(p[6:]==control[k,i][0][6:])
                clock[name+'/end'].append(end-start)
                clock[name+'/read'].append(p[5]-start)
                if name!='control':
                    clock[name+'/ready'].append(p[4]-start)
                    clock[name+'/margin'].append(control[k,i][0][5]-control[k,i][1]-(p[4]-start))
        for name in ARMS[1:]:
            flags={}
            local=defaultdict(Counter)
            for (k,i),(q,tags) in truth.items():
                p,start,end=outputs[name][k,i]
                _,source,rank,mask,ready,read,initial,last=p
                base,cut,returned=control[k,i]
                cost=ready-start
                exact=int(mask==1<<q and (source,rank)==(k,i))
                excl=int(not mask & (1<<q))
                timely=int(exact and cost<250_000_000 and ready<read and cost<base[5]-cut)
                ends=int(exact and cost<250_000_000 and ready<end and cost<returned-cut)
                own=int(exact and cost<250_000_000 and ready<read)
                measure=dict(n=1,exact=exact,excluded=excl,before_read=timely,before_end=ends,own=own)
                local[q].update(measure)
                flags[k,i]=measure
                other=[]
                if j not in (0,4):
                    other.append('outside_smoke_records')
                if len(order[i][0])==2:
                    other.append('concurrent')
                    if lines[0][i][0]==lines[1][i][0]:
                        other.append('same_kind')
                if order[i][1]:
                    other.append('reassigned')
                if name=='prepare':
                    bind.update(caller_correct=int(k==source),stale_field_wrong=int(k!=initial),
                                previous_present=int(last is not None),previous_wrong=int(last is not None and last!=k))
                for tag in tags+other:
                    live[f'{name}/{group}/{tag}'].update(measure)
            for metric in ('exact','before_read','before_end'):
                records[name+'/'+group].update({metric:int(all(5*d[metric]>=4*d['n'] and 20*d['excluded']<=d['n'] for d in local.values()))})
            records[name+'/'+group].update(n=1,six=int(len(local)==6))
            for l,r in pairs:
                for tag in ['all','q'+str(truth[r][0])]+(['outside_smoke_records'] if j not in (0,4) else []):
                    paired[name+'/'+tag].update(n=1,**{m:int(flags[l][m] and flags[r][m])
                                   for m in ('exact','before_read','before_end','own')})
            for i,(lanes,swap) in enumerate(order):
                if len(lanes)==2 and lines[0][i][0]==lines[1][i][0]:
                    for tag in ['same_kind']+(['reassigned'] if swap else []):
                        paired[name+'/'+tag].update(n=1,**{m:int(flags[0,i][m] and flags[1,i][m])
                                       for m in ('exact','before_read','before_end','own')})
        for view in VIEWS:
            for (k,i),(q,tags) in truth.items():
                val=row['masks'][view][k][i]
                early,intake,_=visibility(view,i,row['offset'])
                require((val is None)==(not early and not intake))
                for tag in tags:
                    loss[f'{view}/{group}/{tag}'].update(n=1,exact=int(val==1<<q),
                         excluded=int(val is not None and not val & (1<<q)),miss=int(val is None))
    for group in ('paired','single'):
        key=group+'/all'
        if 'full/'+key in loss:
            for name in ARMS[1:]:
                require(live[name+'/'+key]['exact']==loss['full/'+key]['exact'])
    return dict(binding=bind,live=dict(live),loss=dict(loss),paired=dict(paired),
                durations_ns={k:percentiles(v) for k,v in clock.items()},records=dict(records))
