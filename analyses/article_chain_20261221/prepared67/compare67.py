"""Audit new executions against sealed inputs, not against previous output timestamps."""
from collections import Counter,defaultdict
import gzip
import json
import sys
from timing67 import HERE,check,read,inputs,digest,wire,manifest
from audit67 import delivery,Response,readout,variants,ground,percentile,ARMS


def validate(trial,data,owner,lane,prior):
    page,ids,dest,kind,lang,const,size,batch=data
    lo,hi,a,b=trial['times']
    check(prior[0]<=lo<=hi and prior[1]<=a<=b)
    prior[:]=[hi,b]
    e,records=trial['event'],trial['records']
    check(a<=e['opened']<=e['cut']<=b)
    out=e['outputs']
    check(len(records)==len(out['answers'])==len(e['input'])==len(e['updates'])==2)
    delivery(out,e['cut'],b)
    for i,(k,papers,need,omit) in enumerate(batch):
        r,p=records[i],e['input'][i]
        check(r['attempt']==k and r['page']==page and r['catalog']==k[4])
        check(p==dict(attempt=k,accounts=ids,destination=ids[dest],need=need,**papers,
                      received=p['received'],cut=e['cut']))
        check(a<=r['ready']<=p['received']<=e['opened']==r['opened'])
        check(e['opened']+6_000_000<=r['start']<=r['read']<=r['properties']['at']
              <r['committing']<=r['finish']<=b)
        check(r['read']<=r['probe_start']<=r['changes']['at']<=b)
        if trial['variant']=='warm':
            check(e['opened']<=r['prep_start']<=r['prepared']<=r['probe_start'])
        else:
            check('prep_start' not in r and 'prepared' not in r)
        patterns=dict(properties='1100' if kind<=3 else '0011',
                      changes=('0100','0000' if const else '0001','0000' if const else '1100',
                               '0000','0011')[kind-1])
        for src,s in patterns.items():
            check(wire(r[src])==wire(dict(attempt=k,source=src,values=[c=='1' for c in s],at=r[src]['at'])))
        obs=(Response(p,exercise=True),Response(p))
        early=out['answers'][i]
        check(wire(early)==wire(readout(obs,('papers','need','agree'))))
        last={m:(out['received'],early[m.split('_')[0]]['lab']['phases']) for m in ARMS}
        updates=e['updates'][i]
        check(sorted(x['message']['source'] for x in updates)==
              (['properties'] if omit else ['changes','properties']))
        prev=e['cut']
        t=None
        for packet in updates:
            name=packet['message']['source']
            check(wire(packet['message'])==wire(r[name]) and prev<=packet['receipt'])
            delivery(packet,packet['receipt'],b)
            prev=packet['received']
            for o in obs:
                o.observe(packet['message'],packet['receipt'])
            check(wire(packet['answers'])==wire(readout(obs,variants(name))))
            for m,payload in packet['answers'].items():
                last[m]=prev,payload['lab']['phases']
            if name=='changes':
                t=prev
        check(not obs[0].bad and out['received']<updates[0]['received'])
        check(owner[i]['attempt']==k)
        current,_,actual,q=ground(r,owner[i],ids,size)
        check((current,actual)==(kind,ids[dest]))
        if i==lane:
            work=r['finish']-r['start']
            deadline=min(r['finish'],r['opened']+250_000_000)
            values=dict(work=work,read_to_message=r['changes']['at']-r['read'],
                        submitted=not omit,setup_done='prepared' in r and r['prepared']<r['read'],
                        msg_in_time=t is not None and t<deadline,
                        msg_before_commit=t is not None and t<min(deadline,r['committing']),
                        rel=None if t is None else t-r['start'],budget=deadline-r['start'])
            for m,(at,ph) in last.items():
                valid=(at<deadline and (at<r['start'] if at==out['received'] else at>r['start']))
                values[m]=dict(timely=valid and ph==[q],wrong=valid and len(ph)==1 and q not in ph,
                               excluded=q not in ph,late=not valid and ph==[q],correct=ph==[q],
                               ambiguous=len(ph)>1 and q in ph,phases=ph)
    return values


def compare(mode):
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in (HERE/mode).glob('*.gz')}
    check({n:digest(v) for n,v in raw.items()}==pins)
    h,end=map(json.loads,[raw['plan.json'],raw['finish.json']])
    check(h['code']==manifest() and h['mode']==mode and h['utc_ns']<end['utc_ns'])
    check(end['measure']==pins['measure.jsonl'])
    orig=json.loads(read(mode,'plan.json'))
    owner=list(map(json.loads,read(mode,'owner.jsonl').splitlines()))
    work=inputs(mode)
    check(h['inputs']==digest(wire(work)) and sorted(h['order'])==list(range(len(work))))
    check(Counter(h['first'])==Counter(dict(warm=len(work)//2,cold=len(work)//2)))
    it=iter(map(json.loads,raw['measure.jsonl'].splitlines()))
    prior=[0,0]
    groups=defaultdict(list)
    for n,first in zip(h['order'],h['first']):
        pair={}
        for tag in [first,'warm' if first=='cold' else 'cold']:
            z=next(it)
            check(z['index']==n and z['variant']==tag)
            pair[tag]=validate(z,work[n],owner[2*n:2*n+2],orig['lanes'][n],prior)
        check(all(pair['cold'][m]['phases']==pair['warm'][m]['phases'] for m in ARMS))
        cap=min(v['budget'] for v in pair.values())
        for v in pair.values():
            v['shared_budget']=v['submitted'] and 0<v['rel']<cap
        k,lang,const,size,policy,fault,loss,offset=orig['plan'][n]
        groups['total'].append(pair)
        if fault=='clean' and loss=='none':
            groups['normal'].append(pair)
            groups['normal_'+policy].append(pair)
        groups['phase_'+('q0' if offset==0 else 'q'+str(k))].append(pair)
        if loss!='changes':
            for key in ('delivered',lang,'size_'+str(size),first+'_first',policy):
                groups[key].append(pair)
    check(next(it,None) is None)
    return {k:summary(v) for k,v in groups.items()}


def summary(rows):
    out={'n':len(rows)}
    for tag in ('cold','warm'):
        side=[v[tag] for v in rows]
        result=out[tag]={}
        for field in ('work','read_to_message'):
            result[field]=percentile(v[field] for v in side)
        for field in ('setup_done','submitted','msg_in_time','msg_before_commit','shared_budget'):
            result[field]=sum(v[field] for v in side)
        for m in ARMS:
            result[m]={key:sum(r[m][key] for r in side) for key in
                       ('timely','wrong','excluded','late','correct','ambiguous')}
    for name in ('msg_in_time','msg_before_commit','shared_budget','papers_joint','agree_joint'):
        def outcome(tag):
            value=row[tag][name]
            return value['timely'] if name in ARMS else value
        diff=Counter()
        for row in rows:
            diff[int(outcome('warm'))-int(outcome('cold'))]+=1
        out[name]=dict(won=diff[1],lost=diff[-1])
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:compare(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    row=result['full']['delivered']
    print(row['n'],row['cold']['msg_in_time'],row['warm']['msg_in_time'],row['msg_in_time'])
