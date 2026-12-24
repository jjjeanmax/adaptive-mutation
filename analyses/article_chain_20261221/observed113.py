"""Passive diagnostic of the first held answer and of erroneous q0 decisions."""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from start_score112 import v, s, stats, read, require, archived, marks, selector, prefix
from opportunity103 import ns

MS=1_000_000
MODES=v.ALL+('start112',)
METHODS=('confirm','entry')


def feed(root,mode):
    if mode=='start112':
        for rec,events,_,rows,pins in archived(root,'start'):
            yield rec,events,rows,pins
    else:
        yield from v.feed(root,mode)


def replays(root,mode):
    seen=set()
    for rec,events,rows,pins in feed(root,mode):
        uid=rec['run_id']
        require(uid not in seen and len(rows)==477,'stream')
        seen.add(uid)
        log,ends,_=s.timed(rows)
        flags=marks(events,len(rows))
        choose=selector(flags)
        if 'confirm' not in pins:
            require(mode in v.OLD[:2],'missing control')
            s.old.replay(log,ends,'repeated',pins['repeated'],selector=choose)
        old=s.old.replay(log,ends,'confirm',pins.get('confirm'),selector=choose)
        ref=[(i+r[3],r[4]) for i,r in enumerate(old)]
        new=s.old.replay(log,ends,'entry',pins.get('entry'),selector=prefix(log,flags,ref,'entry'))
        yield rec,events,old,new
    require(len(seen)==216,'population')


def first(calls,left,right):
    """First effective q5 with a request strictly after the boundary."""
    latest=-1
    for i in sorted(range(len(calls)),key=lambda i:(calls[i][1],-i)):
        cut,end,_,shift,q=calls[i]
        if end>=right or end>left+s.DUE:
            break
        if i<=latest:
            continue
        latest=i
        if cut>left and q==5 and end<cut+s.DUE:
            return i
    return None


def verb(e,name):
    return e['source']=='http' and e['status']==200 and e['method']==name


def fresh(events,left,right,cut):
    """Count only available, same-interval records. Test strict onset separately."""
    current=[e for e in events if e['received_s']<cut/1e9 and left<=ns(e['occurred_s'])<right]
    gets=[e for e in current if verb(e,'GET')]
    return Counter(n=1,has_event=int(bool(current)),has_get=int(bool(gets)),
                   after_get=int(any(ns(e['occurred_s'])>left for e in gets)),
                   after_event=int(any(ns(e['occurred_s'])>left for e in current)),
                   events=len(current),get=len(gets))


def stamp(e):
    return round(e['occurred_s']*1e9)


def signals(events,cut):
    """Find all qualifying short markers by their three unique event clocks."""
    rows=sorted(events,key=stamp)
    out=[]
    post=None
    for i,e in enumerate(rows):
        if verb(e,'POST'):
            post=stamp(e)
        if i<2 or not verb(e,'GET') or not 0<=cut-stamp(e)<=100*MS:
            continue
        a,b=rows[i-2:i]
        if verb(a,'GET') and b['source']=='flow' and stamp(e)-stamp(a)<=3*MS:
            if post is None or stamp(e)-post>20*MS:
                out.append((stamp(a),stamp(b),stamp(e)))
    return out


def context(raw,events,cut,left):
    """Replay only the auxiliary flag on the original prefix, without changing answers."""
    times={stamp(e):e['received_s'] for e in events}
    require(len(times)==len(events) and len({stamp(e) for e in raw})==len(raw),'ambiguous stamps')
    base=[e for e in raw if e['received_s']<cut/1e9]
    visible=[e for e in events if e['received_s']<cut/1e9]
    before=signals(base,cut)
    actual=signals(visible,cut)
    require(actual,'no live marker')
    marker=actual[-1]
    result=Counter(n=1,full_marker=int(bool(before)),same_marker=int(marker in before),
                   marker_last_after=int(marker[2]>left),entire_marker_after=int(marker[0]>left),
                   multiple_markers=int(len(actual)>1))
    # A missing POST in the 120 ms search range need not block the actual triple.
    for name,lo,hi in [('range',cut-120*MS,cut),('block',marker[2]-20*MS,marker[0])]:
        relevant=[stamp(e) for e in base if verb(e,'POST') and lo<=stamp(e)<hi]
        lost=[t for t in relevant if t not in times]
        late=[t for t in relevant if t in times and times[t]>=cut/1e9]
        if name=='block':
            require(len(relevant)==len(lost)+len(late),'visible blocker')
        result[name+'_post']=len(relevant)
        result[name+'_lost']=len(lost)
        result[name+'_late']=len(late)
        label='both' if lost and late else 'lost' if lost else 'late' if late else 'neither'
        result[name+'_cases_'+label]=1
    return result


def view(calls,i):
    t,at,_,shift,q=calls[i]
    cut=t+shift*s.STEP
    require(calls[i+shift][0]==cut and cut<=at,'issue cut')
    return cut


def new_early(before,after):
    return before[3]>after[3]==0 and after[4]==5


def schedule(root,mode,baseline,variant,order):
    sums={m:Counter() for m in ('confirm','entry','gain','q0_wrong','q0_early','q0_added',
                               'gain_context','early_context','added_context','routine_context')}
    indices={}
    for rec,events,old,new in replays(root,mode):
        raw=rec['events']
        ts,qs=stats.reference(rec)
        for j in range(1,len(qs)):
            if (qs[j-1],qs[j])!=(4,5) or ts[j]>=s.STOP:
                continue
            left=ts[j]
            right=min(ts[j+1],s.STOP) if j+1<len(ts) else s.STOP
            a,b=(first(seq,left,right) for seq in (old,new))
            key=rec['run_id'],str(left),str(right)
            require(key not in indices,'duplicate transition')
            indices[key]=a is not None,b is not None
            for name,seq,i in [('confirm',old,a),('entry',new,b)]:
                if i is not None:
                    cut=view(seq,i)
                    evidence=fresh(events,left,right,cut)
                    if fresh(events,left,right,seq[i][0])['after_get']:
                        evidence['after_get_at_request']=1
                    sums[name].update(evidence)
                    if name=='entry' and a is None:
                        require(new_early(old[i],seq[i]),'unexpected gain')
                        sums['gain'].update(evidence)
                        sums['gain_context'].update(context(raw,events,cut,left))
        for i,(before,after) in enumerate(zip(old,new,strict=True)):
            j=bisect_left(ts,after[0])-1
            if qs[j]!=0 or after[4] in (0,6):
                continue
            left=ts[j]
            right=min(ts[j+1],s.STOP) if j+1<len(ts) else s.STOP
            cut=view(new,i)
            evidence=fresh(events,left,right,cut)
            evidence['q5']=int(after[4]==5)
            evidence['issue_after_interval']=int(cut>=right)
            evidence['routine']=int(rec['scenario']==0)
            sums['q0_wrong'].update(evidence)
            if new_early(before,after):
                detail=context(raw,events,cut,left)
                sums['q0_early'].update(evidence)
                sums['early_context'].update(detail)
                if before[4] in (0,6):
                    sums['q0_added'].update(evidence)
                    sums['added_context'].update(detail)
                if rec['scenario']==0:
                    sums['routine_context'].update(detail)
    keys=sorted(indices)
    require(len(keys)==66 and sha256(v.study.pack(keys)).hexdigest()==order,'order')
    for j,row in enumerate((baseline,variant)):
        require([i for i,k in enumerate(keys) if indices[k][j]]==row['hits'],'transitions')
    require(sums['q0_wrong']['n']==variant['phase'][0]['wrong'] and
            sums['q0_early']['n']==variant['edits'].get('early_q0',0),'q0 totals')
    require(sums['q0_added']['n']==variant['phase'][0]['wrong']-baseline['phase'][0]['wrong'],
            'net q0 errors')
    return sums,{i for i,k in enumerate(keys) if indices[k]==(False,True)}


def audit(root):
    controls=read('score112_result')
    entries=read('entry112_result')
    controls['start112']=read('start_score112_result')
    entries['start112']=controls['start112']['results']
    order=read('transfer111_result')['order_sha256']
    series={}
    gains=Counter()
    for mode in MODES:
        baseline=controls[mode]
        require(v.sha(v.HERE/(mode+'_trace.json'))==baseline['trace'],'trace digest')
        sums,distinct=schedule(root,mode,baseline['results']['confirm']['total'],
                               entries[mode]['entry']['total'],order)
        gains.update(distinct)
        series[mode]=sums
        print(mode,sums['entry']['n'],sums['gain']['n'],flush=True)
    total={name:sum((v[name] for v in series.values()),Counter()) for name in sums}
    return dict(order_sha256=order,series=series,total=total,
                distinct_gains=len(gains),gain_repeats=Counter(str(n) for n in gains.values()))


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=audit(Path(folder))
    stats.write('observed113_result',output,flags)
    print(output['total'])
