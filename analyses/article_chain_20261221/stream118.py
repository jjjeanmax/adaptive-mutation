"""Transport equivalence under a deliberately assigned outer call per archive run."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure117 as m
from live117 import pack, base
from verify114 import packets
from score117 import stats, read, require, s
from phase_invocation_stream import Invocation, CallConsumer, CallStream, ALL


def convert(e):
    v=e.copy()
    for name in ('occurred','received'):
        v[name+'_ns']=round(v.pop(name+'_s')*1_000_000_000)
    return v


def compare(folder,mode,policy):
    trace=read(mode+'117_trace')
    check=m.sha(m.HERE/(mode+'117_trace.json'))
    require(trace['mode']==mode and read(mode+'117_result')['trace']==check,'prior trace')
    tag='s'*16,'t'*16
    rx=CallConsumer(*tag,policy)
    stream=CallStream(policy)
    counts=Counter()
    prior=None
    phases=Counter()
    for n,(source,saved) in enumerate(zip(m.streams(folder,mode),trace['runs'],strict=True)):
        run,events,scope,aux=source
        uid,expected,pin,raw,pins=saved
        batches=[b for _,b in m.slices(events,m.GRID)]
        require(uid==run['run_id'] and expected==scope and packets(n,batches,aux)==pin,'prior input')
        origin=(n+1)*1_000_000_000_000
        call=Invocation(*tag,n+1,f'c{n:015d}')
        stream.begin(call)
        rx.begin(call,origin,origin)
        if prior is not None:
            require(not rx.receive(prior,origin+1),'late message')
            counts['delayed_packets_rejected']+=1
        rows=s.p.decode(raw)
        _,clock,_=s.timed([z[:6] for z in rows])
        pairs=[None]*len(batches)
        for i,(batch,at) in enumerate(zip(batches,clock,strict=True)):
            row=dict(session=tag[0],task=tag[1],tick=i+4,final=i+1==len(batches),
                     sources=m.SOURCES,events=[convert(e) for e in batch])
            out=stream.update(call,row)
            msg=out['packet']
            for start,q,_ in msg['responses']:
                require(pairs[start-4] is None,'duplicate response')
                pairs[start-4]=[i,q]
                phases[str(q)]+=1
            require(rx.receive(out,origin+at),'receipt')
            if not row['final']:
                view=rx.current(call,origin+at)
                counts['active_singleton']+=int(len(view.possible)==1)
                other=call._replace(call='x'*16)
                require(rx.current(other,origin+at).possible==ALL,'incorrect binding')
                counts['wrong_owner_rejected']+=1
                require(rx.current(call,origin+at)==view,'check modified active view')
                prior=out
            else:
                require(rx.current(call,origin+at).possible==ALL,'closed')
        require(None not in pairs and sha256(pack(pairs)).hexdigest()==pins[policy],
                'changed reply or emission tick '+str(n))
        counts.update(runs=1,requests=len(pairs),events=sum(map(len,batches)))
        if (n+1)%72==0:
            print(mode,policy,n+1,flush=True)
    require(counts['runs']==216 and counts['requests']==sum(phases.values())==103032 and
            set(phases)==set('0123456') and not stream.live,'incomplete check')
    return dict(scenario='synthetic outer identifiers only',policy=policy,mode=mode,trace=check,
                totals=counts,phases=phases)


if __name__=='__main__':
    folder,mode,policy,*flags=sys.argv[1:]
    require(mode in m.CONDITIONS and policy in ('agree','confirm'),'mode')
    with base.live103.models.threadpool_limits(limits=1):
        stats.write(mode+'_'+policy+'118_stream',compare(Path(folder),mode,policy),flags)
