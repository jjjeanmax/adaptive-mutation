"""Paired scoring. Verify inputs and decisions before reading the outcomes."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import parallel109 as p
from parallel109 import require, METHODS, pack, sha, STEP, HERE
from score107 import read, select, old, r, timed, stats

STOP = r.HORIZON
DUE = r.DUE
PAD = 5_000_000


def sessions(root,mode):
    trace = read(mode+'109_trace')
    require(trace['mode']==mode and trace['files']=={k:sha(HERE/k) for k in p.FILES},
            'files changed')
    if mode=='split':
        original,digest = r.check_reference('clean')
        control={uid:log for uid,log in original[36:]}
        require(len(control)==216,'control records')
    for (n,pair),saved in zip(p.groups(root),trace['runs'],strict=True):
        j,counts,commit,pins,compressed=saved
        gateway=p.Ingress(n,mode)
        digest=sha256()
        for i,batch in enumerate(p.prepare(n,pair)):
            for row in gateway.intake(i+4,batch):
                digest.update(pack(row))
        require(n==j and digest.hexdigest()==commit and gateway.counts==Counter(counts)
                and len(pins)==len(gateway.lanes),'input or roster mismatch')
        rows=p.decode(compressed)
        require(len(rows)==477 and all(len(row)==2+len(pins) for row in rows),'tick coverage')
        values=[]
        for i,pin in enumerate(pins):
            require(set(pin)==set(METHODS),'missing rule')
            log,end,elapsed=timed([row[:2]+row[2+i] for row in rows])
            if mode=='split':
                ref=control[pair[i]['run_id']]
                for rec,prev in zip(log,ref,strict=True):
                    require(rec[3:5]==prev[3:5] and rec[21:23]==[max(prev[21],0),prev[22]],
                            'clean scores differ')
            values.append({m:old.replay(log,end,m,pin[m],selector=select) for m in METHODS})
        if mode=='pool':
            values.append(values[0])
        yield pair,values,counts,elapsed


def rate(c,pre=''):
    n=c[pre+'n']
    return n>0 and 5*c[pre+'hit']>=4*n and 20*c[pre+'wrong']<=n


def entry(c,pre,q,call,valid):
    c[pre+'n']+=1
    field='unknown' if call==6 else 'wrong' if call!=q else 'hit' if valid else 'late'
    c[pre+field]+=1
    return field


def assess(table,refs,sample,pad):
    ts,qs=refs
    t,end,_,_,q=sample
    end+=pad
    k=bisect_left(ts,t)-1
    phase=qs[k]
    limit=min(STOP,ts[k+1]) if k+1<len(ts) else STOP
    ready=end<=t+DUE
    outcome=entry(table[phase],'',phase,q,ready and end<limit)
    table[phase]['deadline']+=not ready
    if end<STOP:
        now=qs[bisect_right(ts,end)-1]
        entry(table[now],'use_',now,q,ready)
    return phase,q,outcome


def paired(pairs,a,b):
    qa,x,i=a
    qb,y,j=b
    group='same' if qa==qb else 'different'
    keys=[group]
    if min(qa,qb)==0 and max(qa,qb) in (3,5):
        keys.append('q0q'+str(max(qa,qb)))
    for k in keys:
        v=pairs[k]
        v['n']+=1
        v['both_hit']+=i==j=='hit'
        v['one_hit']+=(i=='hit')!=(j=='hit')
        v['any_wrong']+='wrong' in (i,j)
        v['both_wrong']+=i==j=='wrong'
        v['any_unknown']+=6 in (x,y)
        v['same_call']+=x==y!=6
        v['wrong_as_neighbor']+=qa!=qb and (x==qb or y==qa)


def describe(groups,pairs,alarms):
    phase=[Counter() for _ in range(6)]
    good=[0]*6
    failed=[]
    for profile,grids in sorted(groups.items()):
        valid=[True]*6
        for g,table in enumerate(grids):
            for q,c in enumerate(table):
                for pre in ('','use_'):
                    require(c[pre+'n']==sum(c[pre+k] for k in ('hit','late','unknown','wrong')),
                            'population imbalance')
                if not (rate(c) and rate(c,'use_')):
                    valid[q]=False
                    failed.append([profile,q,50*g,c['n'],c['hit'],c['wrong'],
                                   c['use_n'],c['use_hit'],c['use_wrong']])
                phase[q].update(c)
        for q in range(6):
            good[q]+=valid[q]
    total=sum(phase,Counter())
    require(len(groups)==3 and total['n']==216*477 and
            pairs['different']['n']+pairs['same']['n']==108*477 and alarms['routine']==36,
            'coverage')
    return dict(phase=phase,passed=good,failed=failed,totals=total,pairs=dict(pairs),alerts=alarms)


def per_method(items,m,pad):
    groups=defaultdict(lambda:[[Counter() for _ in range(6)] for _ in range(4)])
    pairs=defaultdict(Counter)
    alarms=Counter()
    for profile,refs,normal,values in items:
        calls=[v[m] for v in values]
        seen=[False,False]
        for i,steps in enumerate(zip(*calls,strict=True)):
            require(steps[0][0]==steps[1][0]==200_000_000+i*STEP,'scope times')
            a,b=(assess(groups[profile][i%4],ref,row,pad) for ref,row in zip(refs,steps,strict=True))
            paired(pairs,a,b)
            for k,(_,q,_) in enumerate((a,b)):
                seen[k] |= q not in (0,6)
        for k,routine in enumerate(normal):
            if routine:
                alarms['routine']+=1
                alarms['alarm']+=seen[k]
    return describe(groups,pairs,alarms)

def compute(folder,mode):
    elapsed=[]
    joined=[]
    total=Counter()
    for pair,values,counts,lag in sessions(folder,mode):
        total.update(counts)
        elapsed.extend(lag)
        joined.append((pair,values))
    items=[]
    roster=[]
    for pair,values in joined:
        require(pair[0]['profile']==pair[1]['profile'],'profile mismatch')
        refs=[stats.reference(row) for row in pair]
        normal=[row['scenario']==0 for row in pair]
        roster.append([row['run_id'] for row in pair])
        items.append((pair[0]['profile'],refs,normal,values))
    require(len(set(sum(roster,[])))==216,'duplicate member')
    require(total['omitted']==(total['draws'] if mode=='conflict' else 0)
            and total['changed']==(total['draws'] if mode=='shared' else 0),'routing drift')
    counts={m:{str(pad):per_method(items,m,pad) for pad in (0,PAD)} for m in METHODS}
    if mode=='pool':
        require(all(counts[m]['0']['pairs']['different']['both_hit']==0 for m in METHODS),
                'shared response')
    elapsed.sort()
    size=len(elapsed)
    require(size==108*477,'cycles')
    clocks=dict(n=size,median_twice_ns=sum(elapsed[size//2-1:size//2+1]),
                p99_ns=elapsed[(size*99+99)//100-1],max_ns=elapsed[-1])
    return dict(results=counts,counts=total,roster=sha256(pack(roster)).hexdigest(),
                trace=sha(HERE/(mode+'109_trace.json')),clocks=clocks)


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in p.MODES,'mode')
    result=compute(Path(root),mode)
    for m,views in result['results'].items():
        v=views['0']
        print(mode,m,v['passed'],v['totals']['hit'],v['totals']['wrong'],
              v['pairs']['different']['both_hit'],v['alerts']['alarm'])
    stats.write(mode+'109_result',result,flags)
