"""Paired r06 stream checks at the original request, including missing messages."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import ownership108 as ref
import score119 as scoring
from binding108 import clock, SCALE, key, returns_for
from verify114 import server, MODES, require, pack, sha, HERE, stats, read

METHODS=('agree','confirm','current','renew')
TARGETS=(3,5)
H=24_000_000_000
DUE=250_000_000


def projected(record,batches):
    """Match only for scoring. Preserve strict arrival cuts and require unique HTTP keys."""
    originals={}
    for i,e in enumerate(record['events']):
        if e['source']=='http':
            require(key(e) not in originals,'ambiguous HTTP key')
            originals[key(e)]=i
    indices={}
    for j,batch in enumerate(batches):
        for event in batch:
            if event['source']!='http':
                continue
            idx=originals[key(event)]
            arrival=event['received_s']
            require(idx not in indices and arrival>=record['events'][idx]['received_s']
                    and j==bisect_right(ref.CUTS,arrival),'bad projected HTTP')
            indices[idx]=j
    return indices


def inspect(item,at,until,client,actual_cut,seq):
    """All times except measured call endpoints use 10^-21 s units (binding108)."""
    request=item.cut_ns//ref.STEP-4
    require(0<=request<len(seq),'schedule')
    cut,end,_,offset,q=seq[request]
    require(cut==item.cut_ns and at<cut*SCALE and at<until and at<client and
            0<=offset<=2 and request+offset<len(seq) and end>=cut+offset*ref.STEP,
            'noncausal response')
    require(actual_cut is None or actual_cut>=request,'HTTP preceded original cut')
    delivered=end*SCALE
    correct=q==item.phase
    same=delivered<until
    timely=correct and same and end<=cut+DUE
    before=delivered<client
    available=actual_cut==request
    by_issue=actual_cut is not None and actual_cut<=request+offset
    measures=dict(correct=correct,wrong=not correct and q!=6,unknown=q==6,
                  same_at_cut=cut*SCALE<=until,same_at_delivery=same,timely=timely,
                  query_before_return=cut*SCALE<client,answer_before_return=before,
                  correct_before_return=correct and before,timely_before_return=timely and before,
                  missing_or_outside=actual_cut is None,
                  later_cut=actual_cut is not None and actual_cut>request,
                  seen_at_request=available,seen_by_issue=by_issue,
                  timely_seen_at_request=timely and available,timely_seen_by_issue=timely and by_issue)
    return {k:int(v) for k,v in measures.items()}


def reference(record,item,times):
    at=clock(record['events'][item.event]['received_s'])
    position=bisect_right(times,at)-1
    require(position>=0 and record['truth'][position]['state']==item.phase,'phase mismatch')
    end=times[position+1] if position+1<len(times) else H*SCALE
    return at,min(end,H*SCALE)


def one_mode(root,mode):
    require(mode in MODES,'mode')
    pin=sha(HERE/(mode+'119_trace.json'))
    verification=read(mode+'119_verify')
    group,meta=scoring.checked(root,mode)
    require(meta['input_hash']==verification['inputs_sha256'] and pin==verification['trace']
            and meta['calls']==verification['ticks']==216*477,'measured data mismatch')
    offset=MODES.index(mode)
    loss,delay=random.Random(1192026+offset),random.Random(1193026+offset)
    digest=sha256()
    tables={q:{name:{} for name in METHODS} for q in TARGETS}
    coverage=Counter()
    for row,calls,_ in group:
        require(row['clock']=='common_monotonic_in_one_process'
                and row['observation_end_s']==24,'clock')
        items=ref.reads(row)
        # Match before consulting the noisy observations and retain every such pair.
        pairs={q:ref.pairs(items,0,q) for q in TARGETS}
        coverage.update(streams=1,direct_GET200=len(items))
        batches,_=server(row['events'],mode,loss,delay)
        digest.update(sha256(b''.join(pack(b) for b in batches)).digest())
        if not any(pairs.values()):
            continue
        indices=projected(row,batches)
        times=[clock(r['time_s']) for r in row['truth']]
        clients=returns_for(row,items)
        coverage['paired_streams']+=1
        used=set()
        for q,sets in pairs.items():
            for a,b in sets:
                uid=(row['run_id'],a.event,b.event)
                require(a.signature==b.signature and a.role=='legit' and b.role=='agent'
                        and a.phase==0 and b.phase==q and a.event!=b.event and
                        not used.intersection((a.event,b.event)),'pair overlap or mismatch')
                used.update((a.event,b.event))
                ends=[reference(row,item,times) for item in (a,b)]
                for method,table in tables[q].items():
                    require(uid not in table,'pair reuse')
                    table[uid]=tuple(inspect(item,at,limit,clients[item.event],indices.get(item.event),
                                              calls[method])
                                     for item,(at,limit) in zip((a,b),ends,strict=True))
    require(digest.hexdigest()==meta['input_hash'] and pin==sha(HERE/(mode+'119_trace.json')),
            'changed delivery')
    return tables,dict(trace=pin,inputs_sha256=meta['input_hash'],coverage=coverage)


def describe(table):
    sides=[Counter(),Counter()]
    both=Counter()
    for pair in table.values():
        for dest,part in zip(sides,pair,strict=True):
            dest.update(part)
        left,right=pair
        both.update({k:left[k]*right[k] for k in left})
    n=len(table)
    for c in sides:
        require(c['correct']+c['unknown']+c['wrong']==n and
                c['missing_or_outside']+c['later_cut']+c['seen_at_request']==n,
                'incomplete sides')
    return dict(pairs=n,streams=len({uid[0] for uid in table}),legit=sides[0],agent=sides[1],
                both=both,either_wrong=sum(s['wrong'] for s in sides)-both['wrong'],
                either_unknown=sum(s['unknown'] for s in sides)-both['unknown'])


def winners(table,field='timely'):
    return {uid for uid,pair in table.items() if all(s[field] for s in pair)}


def overlap(first,second,field='timely'):
    require(first.keys()==second.keys(),'pair drift')
    a,b=winners(first,field),winners(second,field)
    return dict(only_first=len(a-b),only_second=len(b-a),both=len(a&b),either=len(a|b),
                neither=len(first)-len(a|b),both_streams=len({r[0] for r in a&b}))


def compute(root):
    modes={}
    sources={}
    for mode in MODES:
        modes[mode],sources[mode]=one_mode(root,mode)
        print(mode,sources[mode]['coverage'],flush=True)
    require(sources['single']['coverage']==sources['bursts']['coverage'],'changed population')
    summary={}
    for q in TARGETS:
        tables={mode:modes[mode][q] for mode in MODES}
        joint={}
        outcomes={}
        for m in METHODS:
            a,b=(tables[mode][m] for mode in MODES)
            joint[m]={field:overlap(a,b,field) for field in
                      ('timely','correct','timely_seen_at_request','timely_seen_by_issue',
                       'timely_before_return')}
        for mode,methods in tables.items():
            outcomes[mode]={m:describe(table) for m,table in methods.items()}
            outcomes[mode]['renew_vs_others']={m:overlap(methods['renew'],methods[m])
                                                for m in METHODS if m!='renew'}
        summary['q0_q'+str(q)]=dict(by_mode=outcomes,single_vs_bursts=joint)
    return dict(archive=ref.ARCHIVES['r06'][1],sources=sources,retrospective=True,
                reference='stream at original HTTP receipt',comparisons=summary)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=compute(Path(folder))
    stats.write('matched119_result',result,flags)
    for phase,data in result['comparisons'].items():
        print(phase,{m:res['timely'] for m,res in data['single_vs_bursts'].items()})
