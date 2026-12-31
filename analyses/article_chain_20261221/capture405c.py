"""Follow-up to 405B. Use completion ranks and delayed link resolution."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture402 as c
import capture405b as old
from capture405b import digest, require, commit, verify_or_write, Opening, records

ARMS=('base','compact','compact_closed','rank','rank_closed','rank_both',
      'known','known_closed','known_both')


def ranks():
    out={}
    missing=0
    for name,_,row,rec in c.inputs(False):
        key=(name,rec['id'])
        require(key not in out)
        times=[[e['time_s'] for e in row['clients'] if e['actor']==role] for role in c.ref.ACTORS]
        require(all(a==sorted(set(a)) for a in times))
        links=c.ref.compatibility(c.ref.direct(row),row['clients'])
        streams=[[],[]]
        matched=[]
        last=[-1,-1]
        known=[-1.,-1.]
        for i,e in sorted(c.calls(row).items(),key=lambda x:x[1]['received_s']):
            who,ready=links[i]
            if who not in c.ref.ACTORS:
                missing+=1
                continue
            k=c.ref.ACTORS.index(who)
            at=e['received_s']
            rank=bisect_right(times[k],at)
            require(rank>last[k] and ready is not None and ready>=at)
            known[k]=max(known[k],ready)
            item=(rank,rank!=last[k]+1,known[k]<=at)
            streams[k].append(item)
            last[k]=rank
            matched.append((e['target'],e['method'],e['path'],e['status'],who,at))
        require(matched==[(r[0],r[1],r[3],r[4],r[5],r[7]) for r in rec['rows']])
        out[key]=streams
    require(len(out)==276 and missing==2320)
    return out


def project():
    inputs=ranks()
    signatures=[]
    for name,key,work,pairs in old.project():
        signatures.append(digest((name,key,work,pairs)))
        results=[[],[]]
        for side,(line,indices) in enumerate(zip(work,inputs.pop((name,key)),strict=True)):
            observers=Opening(),Opening()
            prior=[]
            for (op,*codes),(rank,gap,known) in zip(line,indices,strict=True):
                if gap or op in ('H','J','R') or (prior and prior[-1]=='O' and op!='O'):
                    prior.clear()
                prior.append(op)
                suffix=''.join(prior).rstrip('O')
                w=op=='O' and suffix.endswith('G') and sum(x in 'DCX' for x in suffix)>=2
                values=[]
                for model,h in zip(observers,codes,strict=True):
                    v=model.observe(rank,op,h[0])
                    require(v.closed==(4 if w else h[0]) and v.witnessed==(h[0]|4 if w else h[0]))
                    by_rank=(v.witnessed,v.closed,v.open_world)
                    values.append((h[0],h[2],h[3],*by_rank,*(by_rank if known else (h[0],)*3)))
                results[side].append((op, gap, known, w, *values))
        yield name,key,results,pairs
    require(not inputs and digest(signatures)==json.loads((HERE/'seal405b.json').read_bytes())['observations'])


def evaluate(rows):
    results={}
    for col, mode in enumerate(('full','loss'),4):
        totals=defaultdict(lambda:defaultdict(Counter))
        def add(tags,values,target,second=None):
            def metric(j):
                one=values[j]
                two=1 if second is None else second[j]
                return one==target and two==1, not (one&target and two&1)
            right,wrong=metric(0)
            for j,arm in enumerate(ARMS):
                ok,bad=metric(j)
                tally=dict(n=1,correct=int(ok),excluded=int(bad),gain=int(ok and not right),
                           lost=int(right and not ok),new_ex=int(bad and not wrong),fixed=int(wrong and not bad))
                for tag in tags:
                    totals[tag][arm].update(tally)
        for (name,key,work,pairs),(source,lab,lines) in zip(rows,records(True),strict=True):
            require((source,lab)==(name,key))
            for side,(line,forecasts) in enumerate(zip(lines,work,strict=True)):
                for i,(q,options) in enumerate(zip(line,forecasts,strict=True)):
                    op,gap,known,w=options[:4]
                    v=options[col]
                    tags=['all',name,'q'+str(q),'other' if side else 'routine']
                    if gap:
                        tags+=['after_gap']
                    if known:
                        tags+=['known']
                    if i and q!=line[i-1]:
                        tags+=['switch','to_q'+str(q)]
                        if known:
                            tags+=['known_to_q'+str(q)]
                    if op=='O':
                        tags+=['opening','opening_q'+str(q),name+'_opening',
                               'other_opening' if side else 'routine_opening']
                        if known:
                            tags+=['known_opening']
                        if w:
                            tags+=['witness','witness_q'+str(q)]
                            if known:
                                tags+=['known_witness']
                            add(['routine_twin'],v,1)
                    add(tags,v,1<<q)
            for i,j in pairs:
                q=lines[1][j]
                require(lines[0][i]==0 and work[0][i][0]==work[1][j][0])
                tags=['pairs']
                if q:
                    tags+=['diff','pair_q'+str(q)]
                    if work[0][i][0]=='O':
                        tags+=['opening_diff']
                add(tags,work[1][j][col],1<<q,work[0][i][col])
        results[mode]=totals
    reference=json.loads((HERE/'results405b.json').read_bytes())['results']
    for mode,t in results.items():
        for tag in ('all','routine','other','switch','to_q2','pairs','diff','opening'):
            for arm,prev in (('base','base'),('compact','witnessed'),('compact_closed','closed')):
                require(t[tag][arm]==reference[mode][tag][prev])
    return results


def main():
    rows=list(project())
    n=sum(len(line) for _,_,work,_ in rows for line in work)
    require(len(rows)==276 and n==202466)
    signatures=[digest(x) for x in rows]
    detail=dict(summary=dict(calls=n,records=len(rows),forecasts=digest(signatures)))
    if sys.argv[1:]==['--score']:
        seal=json.loads((HERE/'seal405c.json').read_bytes())
        require(seal['summary']==detail['summary'] and seal['observations']==digest(signatures))
    else:
        require(not sys.argv[1:])
        commit(signatures,detail,'seal405c.json')
    result=evaluate(rows)
    require(signatures==[digest(x) for x in rows])
    verify_or_write('results405c.json',dict(**detail,results=result))
    print(result['loss']['to_q2']['known'])


if __name__=='__main__':
    main()
