"""Recount all 49 modes from source events and packed clocks independently."""
from base64 import b64decode
from collections import Counter,defaultdict
import json
from pathlib import Path
from statistics import median
import sys
import zlib
from verify272c import OLD,HERE,labels,archive,unpack,require,MAXIMUM
from hashlib import sha256


def deadlines(i,n,history,extra,recent):
    limits=[MAXIMUM]*n
    for m in ('clean','both_bursts/0'):
        tag=f'{i}/{m}/4096'
        flat=f'{i}/{m.partition("/")[0]}/4096'
        for idx,runs in enumerate(history):
            fmt='<11Q3B' if idx<6 else '<14Q4B' if idx==6 else '<19Q4B'
            for j,row in enumerate(unpack(runs[flat if idx<2 else tag],fmt,n)):
                limits[j]=min(limits[j],min(row[1:3] if idx<2 else row[:2] if idx<=6 else row[:4]))
        for record in extra[tag]:
            for j,row in enumerate(unpack(record,'<13Q3B',n)):
                limits[j]=min(limits[j],row[3])
        for j,row in enumerate(unpack(recent[tag],'<15Q3B',n)):
            limits[j]=min(limits[j],*row[:4])
    return limits


def audit(root):
    source=[archive(name)['runs'] for name in (*OLD,'273b','276b')]
    extra=archive('272c')['controls']
    recent=archive('276c')['runs']
    payload=archive('276d')
    require(payload['clock_unit_ns']==100)
    doc=json.loads((HERE/'score276d.json').read_bytes())
    original=json.loads((HERE/'forecasts274d.json').read_bytes())['records']
    steps=('correct','strict','common')
    aggregator=defaultdict(Counter)
    count=0
    for i,truth in enumerate(labels(root)):
        if len(set(y[0] for y in truth))!=6:
            continue
        n=len(truth)
        limits=deadlines(i,n,source,extra,recent)
        shared=limits[:]
        rows={}
        for key in list(payload['runs']):
            pref,_,name=key.partition('/')
            if int(pref)!=i:
                continue
            group=list(unpack(payload['runs'].pop(key),'<11Q3B',n))
            buf,total,check=original[key]
            raw=zlib.decompress(b64decode(buf,validate=True))
            require(sha256(raw).hexdigest()==check and len(raw)==total*7 and n==total)
            require(raw[::7]==bytes(r[-3] for r in group))
            for j,row in enumerate(group):
                shared[j]=min(shared[j],100*min(row[:4]))
            rows[name]=group
        require(len(rows)==49)
        for name,group in rows.items():
            cells=defaultdict(Counter)
            tag=f'{i}/{name}'
            costs=[]
            matches=defaultdict(lambda:([],[]))
            for j,(row,(q,first,sig,side)) in enumerate(zip(group,truth,strict=True)):
                observed,used,failure=row[-3:]
                require(list(row[4:11])==sorted(row[4:11]))
                require(used==(observed if row[7]*100<MAXIMUM else 63))
                correct=not failure and (1<<q)==observed
                valid=correct and used==observed and row[5]<row[6] and row[8]<row[9]
                strict=valid and 100*row[8]<min(limits[j],100*min(row[:4]))
                common=valid and 100*row[8]<shared[j]
                costs.append((2*row[9]-row[2]-row[3])*50)
                result=Counter(n=1,correct=int(correct),strict=int(strict),common=int(common),
                               excluded=int(observed&(1<<q)==0),used_excluded=int(used&(1<<q)==0))
                cells[q].update(result)
                aggregator[name,'all'].update(result)
                if first:
                    aggregator[name,'first'].update(result)
                if sig and sig[0]==3:
                    matches[sig][int(side)].append((correct,strict,common))
                count+=1
            require(doc['median_cost_ns'][tag]==median(costs))
            for q,v in cells.items():
                require(all(doc['cells'][tag][q][k]==x for k,x in v.items()))
            for k,stage in enumerate(steps):
                for left,right in matches.values():
                    for x,y in zip(left,right):
                        aggregator[name,'pair_'+stage].update(pairs=1,head=int(x[k] and y[k]))
                aggregator[name,'gate'][stage]+=int(all(
                    v[stage]>=v['n']-v['n']//5 and max(v['excluded'],v['used_excluded'])<=v['n']//20
                    for v in cells.values()))
    require(count==113239 and not payload['runs'])
    for (m,scope),v in aggregator.items():
        cell=doc['passes'][m] if scope=='gate' else doc['modes'][m][scope]
        require(all(cell[k]==x for k,x in v.items()))
    print('Independent recount verified',count,'registrations, costs, pairs and per-phase gates')


if __name__=='__main__':
    audit(Path(sys.argv[1]))
