"""Passive boundary accounting for new determinate answers on frozen 114 clocks."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify114 as verify
from score114 import s, stats, read, require, chooser
from opportunity103 import ns
from visible111 import _timeline


def rebuild(root,mode):
    """Check all packets and both decision digests before joining any labels."""
    name=mode+'114_trace'
    trace=read(name)
    require(trace['mode']==mode and trace['files']=={k:verify.sha(verify.HERE/k) for k in verify.b.FILES},
            'protocol')
    offset=verify.MODES.index(mode)
    loss,delay,drops=(random.Random(seed+offset) for seed in (1142026,1143026,1144026))
    for n,(r,saved) in enumerate(zip(verify.p.runs(root,'r06'),trace['runs'],strict=True)):
        uid,scope,digest,raw,pins=saved
        batches,counts=verify.server(r['events'],mode,loss,delay)
        returns,_=verify.clients(r['clients'],drops)
        require(uid==r['run_id'] and counts==scope and verify.packets(n,batches,returns)==digest,
                'packet identity')
        rows=verify.p.decode(raw)
        verify.validate(rows)
        log,rx,_=s.timed([z[:6] for z in rows])
        select=chooser(returns,rows,log)
        base,new=(s.old.replay(log,rx,m,pins[m],selector=select) for m in ('confirm','separate'))
        yield r,batches,base,new


def journal(raw,batches):
    """Direct versus internal HTTP is an offline annotation, not an estimator input."""
    source={ns(e['occurred_s']):e for e in raw}
    require(len(source)==len(raw),'ambiguous occurrence')
    result=[]
    for tick,batch in enumerate(batches,4):
        for e in batch:
            t=ns(e['occurred_s'])
            at=ns(e['received_s'])
            key=e['source']
            require(source[t]['source']==key and t<=at<tick*s.STEP
                    and (tick==4 or at>=(tick-1)*s.STEP),'half-open prefix')
            if key=='http':
                key='peer' if source[t]['target']=='peer' else 'direct'
            result.append((t,at,key))
    return result


def availability(events,left,right,limit):
    """Strict prefix. The phase begins at left and ends before right."""
    return {kind for t,at,kind in events if left<=t<right and at<limit}


def inspect(ref,events,reply):
    ts,qs=ref
    cut,at,_,off,q=reply
    used=cut+off*s.STEP
    require(0<=off<=2 and cut<=used<=at<s.STOP and q in (2,3),'reply')
    a=bisect_left(ts,cut)-1
    k=bisect_left(ts,used)-1
    j=bisect_right(ts,at)-1
    require(0<=a<=k<=j,'reference')
    left=ts[j]
    right=min(ts[j+1],s.STOP) if j+1<len(ts) else s.STOP
    # Compare interval indices, not just class codes. A boundary at used
    # belongs to the second interval, after the last visible prefix.
    window='both' if a<k<j else 'by_cut' if a<k else 'after_cut' if k<j else 'stable'
    data=Counter(n=1,already_wrong=int(q!=qs[a]),correct_at_request=int(q==qs[a]),
                 deadline_missed=int(at>cut+s.DUE),used_equal_boundary=int(left==used),
                 receipt_equal_boundary=int(left==at),multiple=int(j-a>1),
                 left_not_yet_observable=int(left>=used))
    data['from_q'+str(qs[a])]+=1
    data['at_cut_q'+str(qs[k])]+=1
    data['at_receipt_q'+str(qs[j])]+=1
    data['answer_q'+str(q)]+=1
    for target,limit in [('cut',used),('receipt',at)]:
        available=availability(events,left,right,limit)
        data[target+'_none']=int(not available)
        data[target+'_no_primary']=int(not available.intersection(('auth','flow','direct')))
        for kind in ('auth','flow','direct','peer'):
            data[target+'_'+kind]=int(kind in available)
    data['arrived_during_processing']=data['cut_none']-data['receipt_none']
    data['first_primary_during_processing']=data['cut_no_primary']-data['receipt_no_primary']
    # Separately audit the local phase of the last prefix, if different.
    limit=min(ts[k+1],s.STOP) if k+1<len(ts) else s.STOP
    visible=availability(events,ts[k],limit,used)
    data['own_cut_none']=int(not visible)
    data['own_cut_no_primary']=int(not visible.intersection(('auth','flow','direct')))
    return ('gain' if qs[j]==q else 'wrong'),window,data


def audit(root,mode):
    target=read('exposure114_result')[mode]
    require(target['trace']==verify.sha(verify.HERE/(mode+'114_trace.json')),'trace')
    groups={typ:{k:Counter() for k in ('all','stable','by_cut','after_cut','both','held')}
            for typ in ('wrong','gain')}
    counts=Counter()
    for rec,batches,base,trial in rebuild(root,mode):
        ref=stats.reference(rec)
        events=journal(rec['events'],batches)
        _,status=_timeline(trial)
        counts['streams']+=1
        for i,(before,after) in enumerate(zip(base,trial,strict=True)):
            if before==after:
                continue
            require(before[:2]==after[:2] and before[3]==after[3],'clock difference')
            counts['changes']+=1
            if after[1]>=s.STOP:
                counts['outside']+=1
                continue
            if after[4]==6:
                require(before[4]==1,'unexpected suppression')
                counts['suppressed']+=1
                continue
            require(before[4]==6 and after[3]==2,'not a final refinement')
            name,window,c=inspect(ref,events,after)
            groups[name]['all'].update(c)
            groups[name][window].update(c)
            if status[i]=='held':
                groups[name]['held'].update(c)
            else:
                require(status[i]=='same_packet','unaccounted receipt')
    old=target['counts']
    require(counts['streams']==216 and counts['changes']==old['changes']
            and counts['outside']==old['outside'] and counts['suppressed']==old['lost']+old.get('avoided',0),
            'edit population')
    for kind,g in groups.items():
        total=g['all']
        require(total['n']==old[kind] and g['held']['n']==old[kind+'_held']
                and total['n']==sum(g[k]['n'] for k in ('stable','by_cut','after_cut','both')),
                'transition population')
        if kind=='wrong':
            require(total['correct_at_request']==old['wrong_after_transition']
                    and total['already_wrong']==old['wrong_already_at_request'],'request contrast')
    return dict(trace=target['trace'],counts=counts,groups=groups)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result={mode:audit(Path(folder),mode) for mode in verify.MODES}
    stats.write('edges115_result',result,flags)
    for mode,r in result.items():
        print(mode,{k:v['all']['n'] for k,v in r['groups'].items()})
