"""Paired stream indications before and after the same operations on the 120 clocks."""
from decimal import localcontext
from pathlib import Path
import random
import sys
import before119 as prior
import matched119 as x
import snap120 as z

METHODS=('agree','renew','ten','chain','full10')
FIELDS=('guaranteed','end_fresh','timely','answer_before_return')


def both(pair):
    return {k:int(all(part[k] for part in pair)) for k in FIELDS}


def replay(folder,mode):
    group,meta=z.checked(folder,mode)
    saved=x.read(mode+'120_snaptrace')
    snap=x.read(mode+'120_snap')
    x.require(meta==x.read(mode+'120_result')['meta'] and len(saved['runs'])==len(group)
              and x.sha(x.HERE/(mode+'120_snaptrace.json'))==snap['trace'],'inputs')
    tables={q:{name:{} for name in METHODS} for q in x.TARGETS}
    offset=x.MODES.index(mode)
    drop,delay=random.Random(1192026+offset),random.Random(1193026+offset)
    masks=z.masks()
    for (row,answers,raw),clock in zip(group,saved['runs'],strict=True):
        loss=next(masks)
        batches,_=x.server(row['events'],mode,drop,delay)
        items=x.ref.reads(row)
        pairs={q:x.ref.pairs(items,0,q) for q in x.TARGETS}
        if not any(pairs.values()):
            continue
        (_,calls,_),_,_,_=z.process(row,answers,raw,loss,clock)
        times=[x.clock(t['time_s']) for t in row['truth']]
        clients=x.returns_for(row,items)
        projected=x.projected(row,batches)
        for q,title in pairs.items():
            for a,b in title:
                uid=(row['run_id'],a.event,b.event)
                x.require(a.signature==b.signature and a.phase==0 and b.phase==q and
                          a.role=='legit' and b.role=='agent','pair')
                for name,table in tables[q].items():
                    x.require(uid not in table,'duplicate')
                    seq=calls[name]
                    pair=[]
                    for item in (a,b):
                        at,limit=x.reference(row,item,times)
                        early=prior.view(row,item,seq)
                        later=x.inspect(item,at,limit,clients[item.event],projected.get(item.event),seq)
                        x.require(not later['query_before_return'],'client timing changed')
                        pair.append(dict(early,**later))
                    table[uid]=both(pair)
    return tables,snap['trace']


def tally(one,two):
    x.require(one.keys()==two.keys(),'cohort changed')
    answer={}
    for field in FIELDS:
        sets={k:{uid for uid,pair in one[k].items() if pair[field] and two[k][uid][field]}
              for k in METHODS}
        base=sets['renew']
        answer[field]={k:dict(single=sum(p[field] for p in one[k].values()),
                         bursts=sum(p[field] for p in two[k].values()),joint=len(v),
                         gained=len(v-base),lost=len(base-v)) for k,v in sets.items()}
    return answer


def compute(folder):
    one,a=replay(folder,'single')
    two,b=replay(folder,'bursts')
    out=dict(retrospective=True,traces=[a,b],results={})
    for q,n in ((3,26),(5,7)):
        ids=one[q]['renew'].keys()
        x.require(len(ids)==n and all(v.keys()==ids for m in (one,two) for v in m[q].values()),'pairs')
        out['results']['q0_q'+str(q)]=dict(n=n,metrics=tally(one[q],two[q]))
    return out


if __name__=='__main__':
    root,*args=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=compute(Path(root))
    x.stats.write('matched120_result',result,args)
    for k,data in result['results'].items():
        print(k,{f:[m[n]['joint'] for n in METHODS] for f,m in data['metrics'].items()})
