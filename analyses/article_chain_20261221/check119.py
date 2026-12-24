"""Post hoc q1 ablation and a necessary feasibility test for all six thresholds."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score119 as st
from phase_renewal_check import CheckedRenewal, OPTIONS
from stale117 import visible, GRID

MODES=('renew',*OPTIONS)


def apply(rows,original,mode):
    policy=CheckedRenewal(mode)
    result=[]
    prev=6
    for i,(r,answer) in enumerate(zip(rows,original,strict=True)):
        start,end,_,shift,proposal=answer
        x,y=r[2:4]
        active='observed' if r[6] else 'empty_window'
        final=i+1==len(rows)
        q=policy.decide(('stream','task'),i+4,x,y,r[7],r[8],status=active,final=final)
        allowed=y==1 or (mode=='twice' and y==6 and x==prev==1)
        st.require(shift==0 and q==(6 if proposal==1 and not allowed else proposal),'variant')
        result.append((start,end,st.s.old.guarded(q,start,end,final),0,q))
        prev=x
    st.require(not policy.entries,'leaked history')
    return result


def bound(records):
    """Fixed top class, monotone threshold per predicted class. No history or user IDs."""
    hits=defaultdict(list)
    totals=Counter()
    for profile,lane,truth,top,p in records:
        cell=profile,truth,lane
        totals[cell]+=1
        if truth==top:
            hits[cell].append(p)
    limits=[1_000_000]*6
    reasons=[None]*6
    empty=[]
    for cell,n in sorted(totals.items()):
        required=(4*n+4)//5
        if len(hits[cell]) < required:
            empty.append([*cell,n,required,len(hits[cell])])
            continue
        limit=sorted(hits[cell],reverse=True)[required-1]
        q=cell[1]
        if reasons[q] is None or limit<limits[q]:
            limits[q]=limit
            reasons[q]=list(cell)
    if empty:
        return dict(insufficient=empty,feasible=False)
    grid=defaultdict(Counter)
    for profile,lane,truth,top,p in records:
        out='uncertain' if top==6 or p<limits[top] else 'correct' if top==truth else 'wrong'
        grid[profile,truth,lane][out]+=1
    st.require(all(5*c['correct']>=4*c.total() for c in grid.values()),'quantile')
    bad=[[*cell,c.total(),c['correct'],c['wrong'],c.total()//20]
         for cell,c in sorted(grid.items()) if c['wrong']>c.total()//20]
    return dict(ceilings=limits,tight_cells=reasons,violations=bad,feasible=not bad,
                cells=[[*k,c] for k,c in sorted(grid.items())])


def thresholds(group):
    rows=[]
    for record,answers,raw in group:
        ts,qs=st.stats.reference(record)
        times=[(cut,arrival,q) for cut,arrival,_,_,q in answers['current']]
        for j,(at,obs) in enumerate(zip(GRID,visible(times,GRID),strict=True)):
            top,p=(6,-1) if obs is None else raw[obs[0]//st.m.STEP-4][7:9]
            rows.append((record['profile'],j%4,qs[bisect_right(ts,at)-1],top,p))
    st.require(len(rows)==102816,'scope')
    return bound(rows)


def run(folder,mode):
    group,counts=st.checked(folder,mode)
    ref=st.read(mode+'119_result')
    audit=st.read(mode+'119_verify')
    st.require(counts==ref['counts'] and audit['inputs_sha256']==counts['input_hash']
               and ref['trace']==audit['trace']==st.m.sha(st.m.HERE/(mode+'119_trace.json')),
               'trace binding')
    cells={name:defaultdict(Counter) for name in MODES}
    links={name:[Counter() for _ in range(6)] for name in MODES}
    failed={name:Counter() for name in MODES}
    timeline=[]
    new=[]
    for rec,answers,rows in group:
        target=st.stats.reference(rec)
        normal=rec['scenario']==0
        methods={'renew':answers['renew']}
        for name in OPTIONS:
            methods[name]=apply(rows,answers['renew'],name)
        timeline.append((rec['profile'],normal,target,methods,None))
        baseline=st.transitions(target,methods['renew'])
        agree=any(q not in (0,6) for *_,q in answers['agree'])
        if normal and not agree:
            for i,(*_,q) in enumerate(methods['renew']):
                if q not in (0,6):
                    new.append(dict(tick=i+4,phase=q,current=rows[i][2],interval=rows[i][3],
                                    score=rows[i][8],first_tick=i==0))
        for name,series in methods.items():
            st.grid(target,series,rec['profile'],cells[name])
            if normal and any(q not in (0,6) for *_,q in series):
                failed[name]['alarmed']+=1
                failed[name]['extra']+=int(not agree)
            for k,lag in st.transitions(target,series).items():
                before=baseline[k]
                hit=lag is not None and lag<=st.s.DUE
                old=before is not None and before<=st.s.DUE
                links[name][k[1]].update(n=1,hit=int(hit),lost=int(old and not hit),
                                   added=int(hit and not old),slower=int(hit and old and lag>before))
    results={}
    for name in MODES:
        main=st.study.score(timeline,name,'total')
        grid=st.summarize(cells[name])
        results[name]=dict(total=sum(cells[name].values(),Counter()),failed=grid['failed'],
                           groups=grid['passed'],request_groups=sum(main['passed']),
                           totals=main['totals'],transitions=links[name],routine=failed[name])
    st.require(results['renew']['total']==ref['measured']['results']['renew']['grid']['total'],
               'grid changed')
    return dict(trace=ref['trace'],additional_q1=new,results=results,thresholds=thresholds(group))


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=run(Path(folder),mode)
        st.stats.write(mode+'119_check',output,flags)
        print(mode,output['additional_q1'],output['thresholds']['feasible'])
