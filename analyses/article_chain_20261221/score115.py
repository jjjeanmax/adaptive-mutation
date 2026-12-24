"""Check timing and codes independently before comparing any outcomes."""
from collections import Counter, defaultdict
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure115 as b
from score114 import (s, stats, read, require, study, clocks, earlier, prior, latest,
                      ref, earliest, clock, SCALE, signatures, reference)
from live115 import RULES, EXTRA
from visible111 import _timeline


def association(events, clients, limit, blind=False):
    """Reconstruct an undirected pairing graph. Both endpoints must have degree one."""
    grouped=defaultdict(list)
    for i,(_,t,c,z) in enumerate(clients):
        grouped[c].append((t,z,i))
    by_client=defaultdict(list)
    by_record=Counter()
    for i,(_,t,c,z) in enumerate(clients):
        for j,(u,status,_,_) in enumerate(events):
            if z==status and t-10_000_000 <= u <= t:
                by_client[i].append(j)
                by_record[j]+=1
    found=set()
    for seq in grouped.values():
        seq.sort()
        if seq[-1][0]<limit:
            continue
        for phase,n,verb in ((2,2,'POST'),(3,3,'GET')):
            rows=seq[-n:]
            if len(rows)<n or any(not 50_000_000<=v[0]-u[0]<=250_000_000
                                 for u,v in zip(rows,rows[1:])):
                continue
            if not all((z in (401,403) if n==2 else z//100==2) for _,z,_ in rows):
                continue
            if blind:
                found.add(phase)
                continue
            idx=[by_client[i][0] for _,_,i in rows if len(by_client[i])==1]
            if len(idx)!=n or any(by_record[j]!=1 or events[j][2]!=verb
                                  or events[j][3] is None for j in idx):
                continue
            refs=[events[j][3] for j in idx]
            if len({v[0] for v in refs})==1 and len({v[1] for v in refs})==(1 if n==2 else 3):
                found.add(phase)
    return next(iter(found)) if len(found)==1 else None


def chooser(batches,aux,rows,log):
    base=[reference(log,i,'confirm') for i in range(len(log))]
    control=signatures([a['regular'] for a in aux],False)
    frozen=[[(round(e['occurred_s']*1e9),e['status'],e['method'],e.get('local_ref'))
             for e in batch if e['source']=='http'] for batch in batches]
    votes={}
    def select(log,i,mode):
        if mode=='agree':
            return reference(log,i,mode)
        k,q=base[i]
        if mode=='confirm':
            return k,q
        if mode=='separate':
            tag=control[k] if rows[k][-1] else None
            x,y=log[k][3:5]
            if tag==2 and q==1 and (x,y)!=(1,1):
                return k,6
            if tag in (2,3) and q==6 and k==i+2 and (x,y) in ((tag,tag),(6,tag),(tag,6)):
                return k,tag
            return k,q
        x,y=log[i][3:5]
        if k==i or not rows[i][-1] or (x,y) not in ((2,6),(6,2),(2,2),(3,6),(6,3),(3,3)):
            return k,q
        channel=mode if mode in EXTRA else 'regular'
        key=i,channel,mode=='older',mode=='unlinked'
        if key not in votes:
            end=(i+4)*b.STEP
            lo=max(0,i-15)
            events=[e for group in frozen[lo:i+1] for e in group if e[0]>=end-710_000_000]
            clients=[c for a in aux[lo:i+1] for c in a[channel] if c[1]>=end-710_000_000]
            votes[key]=association(events,clients,end-(200_000_000 if key[2] else 100_000_000),key[3])
        tag=votes[key]
        if tag in (x,y) and mode!=('link3' if tag==2 else 'link2') and (mode!='latest_link' or x==tag):
            return i,tag
        return k,q
    return select


def certified(folder,mode):
    trace=read(mode+'115_trace')
    require(mode in b.CONDITIONS and trace['mode']==mode and
            trace['files']=={k:b.sha(b.HERE/k) for k in b.FILES},'plan or code drift')
    for n,(stream,saved) in enumerate(zip(b.streams(folder,mode),trace['runs'],strict=True)):
        r,events,counts,aux=stream
        uid,expected,commit,raw,pins=saved
        require(uid==r['run_id'] and counts==expected and set(pins)==set(RULES),'stream')
        digest=sha256()
        delivered=[]
        for i,((_t,items),client) in enumerate(zip(b.slices(events,b.GRID),aux,strict=True)):
            delivered.append(items)
            digest.update(b.pack(dict(session=f's{n//2:011d}',task=f't{n:011d}',tick=i+4,
                                      final=i==476,sources=b.SOURCES,events=items,returns=client)))
        require(commit==digest.hexdigest(),'input commitment')
        rows=s.p.decode(raw)
        require(len(rows)==477 and all(len(z)==7 and z[-1] in (0,1) for z in rows),'tick coverage')
        log,rx,_=s.timed([z[:6] for z in rows])
        choose=chooser(delivered,aux,rows,log)
        calls={m:s.old.replay(log,rx,m,pins[m],selector=choose) for m in RULES}
        require(rx==clocks(rows)['total'],'timing')
        sizes={k:sum(len(row[k]) for row in aux) for k in aux[0]}
        yield r,calls,rx,clocks(rows)['parsed'],sizes,counts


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
        old_state=_timeline(calls[baseline])[1]
        new_state=_timeline(calls[method])[1]
        active=False
        for i,(a,z) in enumerate(zip(calls[baseline],calls[method],strict=True)):
            if a==z:
                continue
            active=True
            require(a[0]==z[0],'request mismatch')
            if baseline=='confirm':
                require(z[3]==0 and a[3] in (1,2) and z[4] in (2,3) and a[1]>z[1],
                        'not a direct acceleration')
            q,old,u=s.assess(temp,refs,a,0)
            _,new,v=s.assess(temp,refs,z,0)
            edits['total']+=1
            edits['normal']+=normal
            edits['advance_'+str(a[3]-z[3])]+=1
            edits[f'q{q}_{u}_to_{v}']+=1
            edits[f'issued_{old}_to_{new}']+=1
            def reception(row):
                if row[1]>=s.STOP:
                    return 'outside'
                now=refs[1][s.bisect_right(refs[0],row[1])-1]
                if row[4]==6:
                    return 'unknown'
                return 'right' if row[4]==now else 'wrong'
            left,right=reception(a),reception(z)
            edits['receipt_'+left+'_to_'+right]+=1
            if new_state[i]=='held':
                edits['held_'+right]+=1
            if old_state[i]=='held':
                edits['old_held_'+left]+=1
        edits['changed_streams']+=active
    return edits


def gate(control,new,base,extra):
    def failed(x):
        return {tuple(row[:2]) for row in x['failed']}
    lost=sorted([list(v) for v in failed(new)-failed(base)])
    phase={}
    for q in range(6):
        phase[q]={field:new['phase'][q].get(field,0)-base['phase'][q].get(field,0)
                  for field in ('hit','wrong','unknown','use_hit','use_wrong','use_unknown')}
    totals={k:new['totals'].get(k,0)-base['totals'].get(k,0)
            for k in ('hit','wrong','unknown','use_hit','use_wrong','use_unknown')}
    ok=None
    if control=='confirm':
        ok=(phase[3]['hit']>0 and phase[2]['use_wrong']<0
            and all(phase[q][f]<=0 for q in (0,4) for f in ('wrong','use_wrong'))
            and all(totals[f]<=0 for f in ('use_wrong','unknown','use_unknown'))
            and not lost and not extra)
    elif control=='separate':
        ok=phase[3]['hit']>=0 and totals['use_wrong']<0
    return dict(delta=phase,totals=totals,extra_routine_alarms=extra,lost_groups=lost,
                absolute=not new['failed'],passed=ok)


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
    for m in ('confirm','separate','unlinked'):
        checks={v:gate(m,out['linked'][v],out[m][v],len(alarm['linked']-alarm[m]))
                for v in study.VIEWS}
        contrasts[m]=dict(checks,edits=compare(group,'linked',m))
    return dict(results=out,counts=sizes,clients=stats_by_client,
                before=before_reads(archive),comparisons=contrasts,
                trace=b.sha(b.HERE/(mode+'115_trace.json')))


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=score(Path(folder),mode)
    stats.write(mode+'115_result',result,flags)
