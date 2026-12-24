"""Paired, task-local return evidence. Freeze predictions before applying any label."""
from collections import Counter, defaultdict
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure114 as b
from score113 import s, stats, read, require, study, clocks
from choose107 import select as reference
from prior109 import ref, earliest, clock, SCALE, prior, latest
from live114 import RULES, EXTRA


def signatures(batches, pooled):
    """Flat recomputation from the preceding 14 slices, including the first 200 ms."""
    result = []
    for i in range(len(batches)):
        end = (i+4)*b.STEP
        rows = defaultdict(list)
        for group in batches[max(0,i-14):i+1]:
            for at,t,c,status in group:
                require(t<=at<end,'noncausal return')
                if t >= end-14*b.STEP:
                    rows[0 if pooled else c].append((t,status))
        tags = set()
        for seq in rows.values():
            seq.sort(key=lambda x:x[0])
            if len(seq)<2 or seq[-1][0] < end-4*b.STEP:
                continue
            def spaced(j):
                d = seq[-j][0]-seq[-j-1][0]
                return b.STEP <= d <= 5*b.STEP
            if not spaced(1):
                continue
            if set(status for _,status in seq[-2:]) <= {401,403}:
                tags.add(2)
            if len(seq)>=3 and spaced(2) and all(status//100==2 for _,status in seq[-3:]):
                tags.add(3)
        result.append(next(iter(tags)) if len(tags)==1 else None)
    return result


def chooser(batches,rows,log):
    marks={key: signatures([z[key] for z in batches],False) for key in ('regular',*EXTRA)}
    marks['pooled'] = signatures([z['regular'] for z in batches],True)
    base=[reference(log,i,'confirm') for i in range(len(log))]
    def select(log,i,mode):
        if mode=='agree':
            return reference(log,i,mode)
        k,q=base[i]
        if mode=='confirm' or not rows[k][-1]:
            return k,q
        tag=marks[mode if mode in marks else 'regular'][k]
        x,y=log[k][3:5]
        if tag==2 and mode!='successes':
            if q==1 and (x!=1 or y!=1):
                return k,6
        elif tag!=3 or mode=='denials':
            return k,q
        if q==6 and k==i+2 and (x,y) in ((tag,tag),(6,tag),(tag,6)):
            # An expired q1 has current 1, a suppressed q4 has current 4.
            # Neither can match these new symbols.
            return k,tag
        return k,q
    return select


def certified(folder,mode):
    trace=read(mode+'114_trace')
    require(mode in b.CONDITIONS and trace['mode']==mode and
            trace['files']=={k:b.sha(b.HERE/k) for k in b.FILES},'plan or code drift')
    for n,(stream,saved) in enumerate(zip(b.streams(folder,mode),trace['runs'],strict=True)):
        r,events,counts,aux=stream
        uid,expected,commit,raw,pins=saved
        require(uid==r['run_id'] and counts==expected and set(pins)==set(RULES),'stream')
        digest=sha256()
        for i,((_t,items),client) in enumerate(zip(b.slices(events,b.GRID),aux,strict=True)):
            digest.update(b.pack(dict(session=f's{n//2:011d}',task=f't{n:011d}',tick=i+4,
                                      final=i==476,sources=b.SOURCES,events=items,returns=client)))
        require(commit==digest.hexdigest(),'input commitment')
        rows=s.p.decode(raw)
        require(len(rows)==477 and all(len(z)==7 and z[-1] in (0,1) for z in rows),'tick coverage')
        log,rx,_=s.timed([z[:6] for z in rows])
        choose=chooser(aux,rows,log)
        calls={m:s.old.replay(log,rx,m,pins[m],selector=choose) for m in RULES}
        require(rx==clocks(rows)['total'],'timing')
        sizes={k:sum(len(row[k]) for row in aux) for k in aux[0]}
        yield r,calls,rx,clocks(rows)['parsed'],sizes,counts


def earlier(calls,rx):
    accepted,_=latest([(i+r[3],r[4]) for i,r in enumerate(calls)],rx)
    rows=[(at*SCALE,calls[i][0]*SCALE,(calls[i][0]+b.STEP*calls[i][3])*SCALE,q)
          for at,i,q in accepted]
    return calls,rows,[r[0] for r in rows]


def before_reads(archive):
    """Both answers must already be held before the earliest associated record."""
    tallies={m:{k:Counter() for k in ('q0_q3','q3_q3')} for m in RULES}
    for r,calls,rx,*_ in archive:
        items=ref.reads(r)
        matched={q:ref.pairs(items,q,3) for q in (0,3)}
        if not any(matched.values()):
            continue
        starts=earliest(r['events'])
        ts=[clock(t['time_s']) for t in r['truth']]
        qs=[t['state'] for t in r['truth']]
        for m in RULES:
            schedule=earlier(calls[m],rx)
            for q,pairs in matched.items():
                dest=tallies[m][f'q{q}_q3']
                for pair in pairs:
                    sides=[]
                    held=[]
                    dest['n']+=1
                    for p in pair:
                        t=clock(r['events'][p.event]['occurred_s'])
                        first=starts[p.event]
                        require(first<=t,'read order')
                        v=prior(schedule,t,first,p.phase,ts,qs)
                        sides.append(v)
                        # Query the state at the earlier boundary itself. A more recent
                        # receipt between that boundary and the GET cannot replace it.
                        k=s.bisect_right(ts,first)-1
                        require(k>=0,'unlabelled first event')
                        before=prior(schedule,first,first,qs[k],ts,qs)
                        held.append(before['strict'] and k==s.bisect_right(ts,t)-1)
                    dest['direct']+=all(v['strict'] for v in sides)
                    dest['strict']+=all(held)
                    dest['unreplaced']+=all(v['before_internal'] for v in sides)
                    dest['wrong']+=any(v['state']=='wrong' for v in sides)
    for x in tallies.values():
        require([x[k]['n'] for k in ('q0_q3','q3_q3')]==[26,59],'matched denominator')
    return tallies


def compare(group,method,baseline):
    edits=Counter()
    for profile,normal,refs,calls,_ in group.values():
        temp=[Counter() for _ in range(6)]
        for a,z in zip(calls[baseline],calls[method],strict=True):
            require(a[:2]==z[:2] and a[3]==z[3],'shifted response')
            if a[4]==z[4]:
                continue
            q,old,_=s.assess(temp,refs,a,0)
            _,new,_=s.assess(temp,refs,z,0)
            edits[f'q{q}_{old}_to_{new}']+=1
            edits['total']+=1
            edits['normal']+=normal
            if z[1]<s.STOP:
                now=refs[1][s.bisect_right(refs[0],z[1])-1]
                edits[f'received_q{now}_{old}_to_{new}']+=1
            else:
                edits['outside']+=1
    return edits


def failed_cells(result):
    return {tuple(row[:2]) for row in result['failed']}


def gate(new,base,extra):
    delta3=new['phase'][3]['hit']-base['phase'][3]['hit']
    delta2=new['phase'][2]['use_wrong']-base['phase'][2]['use_wrong']
    delta0=new['phase'][0]['wrong']-base['phase'][0]['wrong']
    lost=sorted([list(v) for v in failed_cells(new)-failed_cells(base)])
    return dict(q3_timely_delta=delta3,q2_receipt_errors_delta=delta2,
                q0_errors_delta=delta0,extra_routine_alarms=extra,lost_groups=lost,
                passed=delta3>0 and delta2<0 and delta0<=0 and not lost and not extra)


def score(folder,mode):
    archive=list(certified(folder,mode))
    require(len(archive)==216,'population')
    group={}
    sizes=Counter()
    stats_by_client=Counter()
    for r,calls,rx,parsed,aux,counts in archive:
        uid=r['run_id']
        n=len({x['actor'] for x in r['clients'] if x['time_s']<24})
        normal=r['scenario']==0
        require(uid not in group and n==2-int(normal),'two-client scope')
        stats_by_client[str(n)]+=1
        sizes.update(aux)
        sizes.update(input=counts[0],dropped=counts[1],after=counts[2])
        group[uid]=r['profile'],normal,stats.reference(r),calls,parsed
    alarm={m:{uid for uid,(_,normal,_,calls,_) in group.items()
              if normal and any(w[4] not in (0,6) for w in calls[m])} for m in RULES}
    out={}
    for m in RULES:
        views={}
        for view in study.VIEWS:
            data=study.score(group.values(),m,view)
            data.pop('changes')
            if view!='total':
                data.pop('cells')
            views[view]=data
        require(views['total']['alerts']['alarm']==len(alarm[m]),'alarm')
        second=[Counter() for _ in range(6)]
        for _,normal,labels,streams,_ in group.values():
            if not normal:
                for sample in streams[m]:
                    s.assess(second,labels,sample,0)
        require(sum(x['n'] for x in second)==180*477,'dual-client roster')
        out[m]=dict(views,two_clients=second)
    contrasts={}
    for m in ('confirm','pooled'):
        checks={v:gate(out['separate'][v],out[m][v],len(alarm['separate']-alarm[m]))
                for v in study.VIEWS}
        contrasts[m]=dict(checks,edits=compare(group,'separate',m))
    return dict(results=out,counts=sizes,clients=stats_by_client,
                before=before_reads(archive),comparisons=contrasts,
                trace=b.sha(b.HERE/(mode+'114_trace.json')))


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=score(Path(folder),mode)
    stats.write(mode+'114_result',result,flags)
