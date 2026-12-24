"""WAIT111. Retrospective paired contrasts, using only barrier110 clocks and codes."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from availability110 import s, sha, stats, read, p, require, HERE, prefixes, reconstruct, ordered
from opportunity103 import ns

MODES=('first','delayed','rule')
PAIRS=((0,1),(1,2),(0,2))
SCORES=('hit','wrong','unknown','late')


def evaluate(ref,t,end,code):
    """Match score109, including a raw late answer and an excluded horizon."""
    ts,qs=ref
    a=bisect_left(ts,t)-1
    b=bisect_right(ts,end)-1
    require(0<=a<=b and t<=end and code in range(7),'scope')
    limit=min(s.STOP,ts[a+1]) if a+1<len(ts) else s.STOP
    request=qs[a],stats.verdict(qs[a],end,t,limit,code)
    receipt=(qs[b],stats.verdict(qs[b],end,t,s.STOP,code)) if end<s.STOP else (None,None)
    return request,receipt


def contrasts(ref,first,code,row):
    t,end,_,shift,q=row
    require(first<=end and (shift==0)==(first==end),'clock')
    return (evaluate(ref,t,first,code),evaluate(ref,t,end,code),evaluate(ref,t,end,q))


def paired():
    return dict(levels={k:Counter() for k in MODES},
                differences={MODES[i]+'_to_'+MODES[j]:Counter() for i,j in PAIRS})


def count(tab,states,which,only5=False):
    """Compare common members only. Disjoint groups are counted separately."""
    selected=[(q,v) if not only5 or q==5 else (None,None)
              for q,v in (x[which] for x in states)]
    for level,(_,status) in zip(tab['levels'].values(),selected,strict=True):
        if status:
            level['n']+=1
            level[status]+=1
    for changes,(i,j) in zip(tab['differences'].values(),PAIRS,strict=True):
        qa,a=selected[i]
        qb,b=selected[j]
        if a and b:
            changes['common']+=1
            changes['gain']+=int(a!='hit' and b=='hit')
            changes['loss']+=int(a=='hit' and b!='hit')
            changes['corrected_wrong']+=int(a=='wrong' and b=='hit')
            changes['hit_to_wrong']+=int(a=='hit' and b=='wrong')
            changes['changed_phase']+=int(qa!=qb)
        elif a:
            changes['exit']+=1
            changes['exit_'+a]+=1
        elif b:
            changes['enter']+=1
            changes['enter_'+b]+=1


def check(tab):
    for v in tab['levels'].values():
        require(v['n']==sum(v[k] for k in SCORES),'coverage')
    for d,(i,j) in zip(tab['differences'].values(),PAIRS,strict=True):
        a,b=[tab['levels'][MODES[k]] for k in (i,j)]
        require(a['n']==d['common']+d['exit'] and b['n']==d['common']+d['enter']
                and b['hit']-a['hit']==d['gain']-d['loss']+d['enter_hit']-d['exit_hit'],
                'unpaired')


def neighbours(log,times,seq,k,ref,events,keep):
    """Only on the original errors. Adjacent observed scores are not new rules."""
    ts,qs=ref
    t,end,_,shift,q=seq[k]
    last=k+shift
    a,z=last-1,last+1
    first=bisect_left(ts,t)-1
    i=bisect_right(ts,end)-1
    require(0<=a and z<len(times) and end==times[last] and qs[i]==5 and q not in (5,6),
            'missing adjacent slice or not a q5 error')
    stop=ts[i+1] if i+1<len(ts) else s.STOP
    new=any(ts[i]<=ns(e['occurred_s'])<stop for e in events[keep[last][2]:keep[z][2]])
    changed=keep[last][2]<keep[z][2]
    result=Counter(n=1)
    result['answer_'+str(q)]+=1
    result['from_'+str(qs[first])]+=1
    result['last_current_matches']+=int(log[last][3]==q)
    result['last_q5_signal']+=int(5 in log[last][3:5])
    result['prior_before_request']+=int(a<k)
    result['next_new_in_interval']+=int(new)
    result['next_request_q5']+=int(seq[k+1][4]==5)
    result['overwritten']+=int(any(r[1]<=end for r in seq[k+1:k+3]))
    for prefix,h in [('prior',a),('next',z)]:
        now,verdict=evaluate(ref,t,times[h],q)[1] if h>=k else (None,None)
        current,onset=log[h][3:5]
        result[prefix+'_codes_'+str(current)+'_'+str(onset)]+=1
        result[prefix+'_q5_signal']+=int(5 in (current,onset))
        if h<k:
            continue
        result[prefix+'_in_time']+=int(times[h]<=t+s.DUE and now is not None)
        result[prefix+'_q5_at_receipt']+=int(now==5)
        result[prefix+'_same_code_hit']+=int(verdict=='hit')
        if 5 in (current,onset) and now==5 and times[h]<=t+s.DUE:
            result[prefix+'_timely_q5_signal']+=1
            if h==z:
                result['signal_with_new_event']+=int(changed)
                result['signal_with_new_in_interval']+=int(new)
                result['signal_beyond_three_cuts']+=int(z>k+2)
                result['signal_overwritten']+=int(any(r[1]<=times[z] for r in seq[k+1:k+4]))
    return ('transition' if first!=i else 'stable'),result


def inputs(folder,baseline):
    path='barrier110_trace'
    require(sha(HERE/(path+'.json'))==baseline['trace'],'trace')
    saved=read(path)['runs']
    require(len(saved)==108,'pair count')
    for i,(pair,row) in enumerate(zip(ordered(folder),saved,strict=True)):
        streams,_,lost=reconstruct(pair,i)
        lanes=streams['conflict']
        digest=sha256()
        for k,batches in enumerate(zip(*(p.b.slices(ev,p.DENSE) for ev in lanes),strict=True)):
            for j,(_,batch) in enumerate(batches):
                digest.update(p.pack(dict(session=f's{i:011d}',task=p.LANES[j],tick=k+4,
                                          events=batch,final=k==476,sources=p.b.SOURCES)))
        require(i==row[0] and lost==row[1] and digest.hexdigest()==row[2],'input mismatch')
        rows=p.decode(row[4])
        for j,r in enumerate(pair):
            log,times,_=s.timed([z[:2]+z[2+j] for z in rows])
            seq={m:s.old.replay(log,times,m,row[3][j][m],selector=s.select) for m in p.METHODS}
            yield r,lanes[j],log,times,seq


def audit(folder):
    baseline=read('barrier110_result')
    expected=read('error110_result')
    scopes=('all_request','all_receipt','slow5_request','slow5_receipt',
            'errors_request','errors_receipt','errors_receipt5')
    result={m:{k:paired() for k in scopes} for m in p.METHODS}
    grids={m:[Counter() for _ in range(4)] for m in p.METHODS}
    adjacent={k:Counter() for k in ('stable','transition')}
    unique=Counter()
    for r,events,log,times,seq in inputs(folder,baseline):
        ref=stats.reference(r)
        slow=r['profile']=='slower_agent'
        keep=prefixes(events,p.DENSE) if slow else []
        cuts=set()
        intervals=set()
        for k,orig in enumerate(seq['agree']):
            t,end,_,shift,q=orig
            error=slow and evaluate(ref,t,end,q)[1]==(5,'wrong')
            if error:
                cuts.add(k+shift)
                intervals.add(bisect_right(ref[0],end)-1)
                group,fields=neighbours(log,times,seq['agree'],k,ref,events,keep)
                adjacent[group].update(fields)
            for m,tab in result.items():
                states=contrasts(ref,times[k],log[k][3],seq[m][k])
                count(tab['all_request'],states,0)
                count(tab['all_receipt'],states,1)
                if slow:
                    count(tab['slow5_request'],states,0,True)
                    count(tab['slow5_receipt'],states,1,True)
                    phase,status=states[2][1]
                    if phase==5:
                        grids[m][k%4].update(['n',status])
                if error:
                    count(tab['errors_request'],states,0)
                    count(tab['errors_receipt'],states,1)
                    count(tab['errors_receipt5'],states,1,True)
        unique.update(streams=int(bool(cuts)),cuts=len(cuts),intervals=len(intervals))
    for m,tab in result.items():
        for group in tab.values():
            check(group)
        totals=baseline['results'][m]['raw']['totals']
        for view,pre in [('all_request',''),('all_receipt','use_')]:
            observed=tab[view]['levels']['rule']
            require(all(observed[k]==totals.get(pre+k,0) for k in ('n',*SCORES)),'global totals')
        for c,e in zip(grids[m],expected[m],strict=True):
            require(all(c[k]==e.get(k,0) for k in ('n',*SCORES)),'q5 totals')
        require(tab['errors_request']['levels']['rule']['n']==46,'error subset')
    return dict(rules=result,adjacent=adjacent,distinct=unique,trace=baseline['trace'])


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    result=audit(Path(folder))
    stats.write('contrast111_result',result,flags)
    for m,v in result['rules'].items():
        print(m,[v['all_request']['levels'][k]['hit'] for k in MODES])
    print(result['distinct'])
