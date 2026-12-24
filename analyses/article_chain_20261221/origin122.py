"""Observed evidence behind a ten abstention replaced by mix on the 121 application grid."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score121 as s
import first121 as a
import client121 as c
from phase_dual import KEEP
from score121 import require,sha,HERE,z,GRID,DUE

KINDS=('both','main_only','client_only','neither')


def source_kind(main,client):
    return KINDS[2*int(not main)+int(not client)]


def marks(events,streams,loss,message,start,cut):
    """Available at request, with the original 10 ms lag. Keep full-prefix and 1.2 s views."""
    tick,_,packet,_,ten,observed=message
    require(tick*s.STEP==cut and observed and ten==6,'wrong input row')
    until=cut-c.LAG
    info=c.snapshot(streams,loss,cut,start,observed)
    require(packet==z.make(streams[0],cut,loss)['ten'] and info['complete']
            and packet['until']==until,'missing client snapshot')
    left=cut-KEEP
    by_stamp=streams[1]
    direct=[by_stamp[stamp] for part in packet['parts'] for stamp,_ in part['tail']
            if stamp>=left]
    raw_main=bool(a.present(events,start,cut))
    raw_client=bool(info['fresh'])
    main=bool(a.present(events,max(left,start),cut))
    client=any(stamp>=start for stamp in direct)
    require((not main or raw_main) and (not client or raw_client),'prefix coverage')
    return source_kind(raw_main,raw_client),source_kind(main,client)


def table():
    return dict(n=0,proposed=Counter(),prefix=Counter(),model_window=Counter(),
                same_interval=Counter(),changed_interval=Counter(),
                previous_phase=Counter(),by_proposal={str(k):Counter() for k in range(6)},
                first_250=Counter(),first_250_slow=Counter(),right_at_cut=Counter())


def account(data,ref,at,cut,code,channels,profile):
    """The target phase is at application. A later re-entry opens a different interval."""
    ts,qs=ref
    k=bisect_right(ts,at)-1
    j=bisect_left(ts,cut)-1
    require(0<=j<=k and cut<=at<cut+DUE and code in range(6),'invalid application')
    prefix,window=channels
    require(prefix in KINDS and window in KINDS and
            (j==k or prefix==window=='neither'),'post-transition leak')
    for cell in data:
        cell['n']+=1
        cell['proposed'][str(code)]+=1
        cell['by_proposal'][str(code)][prefix]+=1
        cell['prefix'][prefix]+=1
        cell['model_window'][window]+=1
        cell['same_interval' if j==k else 'changed_interval'][prefix]+=1
        if at-ts[k]<DUE:
            cell['first_250'][prefix]+=1
            if profile==a.PROFILE:
                cell['first_250_slow'][prefix]+=1
        if code==qs[j]:
            cell['right_at_cut'][prefix]+=1
        if k and code==qs[k-1]:
            cell['previous_phase'][prefix]+=1


def applications(ref,answers,events,streams,masks,messages,profile,groups):
    t,m=answers['ten'],answers['mix']
    require(len(t)==len(m)==len(messages)==len(masks)==477,'calls')
    used=set()
    n=0
    for use,prior,now in zip(GRID,a.active(t,GRID),a.active(m,GRID),strict=True):
        require((prior is None)==(now is None),'missing response')
        if prior is None:
            continue
        require(prior[:2]==now[:2],'different delivery schedule')
        if prior[2]!=6 or now[2]==6:
            continue
        i=c.applied_index(m,now,use)
        require(c.applied_index(t,prior,use)==i,'different source cuts')
        k=bisect_right(ref[0],use)-1
        require(k>=0,'unlabelled phase')
        q=ref[1][k]
        outcome='correct' if q==now[2] else 'wrong'
        dest=groups[outcome]
        channels=marks(events,streams,masks[i],messages[i],ref[0][k],now[0])
        account((dest['all'],dest['phase'][q]),ref,use,now[0],now[2],channels,profile)
        n+=1
        used.add(i)
    return n,len(used)


def check(cell):
    n=cell['n']
    require(n==cell['prefix'].total()==cell['model_window'].total()==cell['proposed'].total()
            and cell['prefix']==cell['same_interval']+cell['changed_interval']
            and cell['prefix']==sum(cell['by_proposal'].values(),Counter())
            and all(c.total()==cell['proposed'][q] for q,c in cell['by_proposal'].items())
            and cell['first_250_slow']<=cell['first_250']<=cell['prefix']
            and cell['right_at_cut']<=cell['prefix'] and cell['previous_phase']<=cell['prefix'],
            'unreconciled totals')


def report(root,mode,known):
    group,clock=s.restore(root,mode)
    path=HERE/(mode+'121_trace.json')
    require(sha(path)==known['trace'] and clock==known['extra_ns'] and len(group)==216,'trace')
    groups={key:dict(all=table(),phase=[table() for _ in range(6)]) for key in ('correct','wrong')}
    counts=Counter()
    masks=z.masks()
    for rec,answers,_,messages in group:
        ref=z.stats.reference(rec)
        events=a.evidence(e for message in messages for e in message[1])
        streams=c.sources(rec)
        n,unique=applications(ref,answers,events,streams,next(masks),messages,rec['profile'],groups)
        counts.update(applications=len(GRID),replacements=n,unique_requests=unique,
                      streams=1,streams_with_replacements=int(n>0))
    changes=known['diagnostics']['mix']['changes_vs_ten']
    for label,totals in groups.items():
        overall=totals['all']
        for cell in (overall,*totals['phase']):
            check(cell)
        require(overall['n']==changes['unknown_'+label]==sum(x['n'] for x in totals['phase'])
                and overall['prefix']==sum((x['prefix'] for x in totals['phase']),Counter()),
                'changes vs ten')
    require(counts['applications']==102816 and counts['replacements']==sum(r['all']['n']
            for r in groups.values()) and sha(path)==known['trace'],'coverage or file drift')
    return dict(trace=known['trace'],counts=counts,**groups)


def compute(root):
    result=z.read('summary121')
    sources=sha(HERE/'summary121.json')
    modes={}
    for mode in s.m.MODES:
        item=modes[mode]=report(root,mode,result['modes'][mode])
        print(mode,[(name,item[name]['all']['prefix']) for name in ('correct','wrong')],flush=True)
    require(sources==sha(HERE/'summary121.json'),'changed summary')
    return dict(retrospective=True,summary=sources,client_lag_ns=c.LAG,window_ns=KEEP,
                scope='one applied ten unknown replaced by a single mix answer',modes=modes)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with localcontext() as ctx:
        ctx.prec=60
        result=compute(Path(folder))
    z.stats.write('origin122_result',result,flags)
