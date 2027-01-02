"""Optimistic, finite-sample recognition bounds for the sealed 477 design.

No fitting. An oracle may see the true labels to choose the best fixed
function per observation class, but cannot distinguish identical inputs.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture477 import tasks, classify, require, load, N


def partition():
    parts={name:defaultdict(Counter) for name in ('history','logical','program','both')}
    for n in range(N):
        for key,line,plans,_ in tasks(n,False):
            route=key[3]
            for label,(actual,prior,observed) in enumerate(plans):
                active=actual if observed is not None else None
                common=(tuple(line),route)
                observations={
                    'history':(),
                    'logical':(classify(active),classify(prior),classify(observed)),
                    'program':(active,),
                    'both':(active,prior,observed)}
                for field,value in observations.items():
                    parts[field][common,value][label]+=1
    return {name:Counter((r[0],r[1]) for r in table.values()) for name,table in parts.items()}


def upper(counts,label,cap):
    # If we always pick the given label on a class, hits and new exclusions
    # are additive. Returning both everywhere else costs no exclusions.
    # This relaxes the requirement to classify the opposite label too.
    best=[0]*(cap+1)
    for count,multiplicity in counts.items():
        gain,price=count[label],count[1-label]
        for _ in range(multiplicity):
            for b in range(cap,price-1,-1):
                best[b]=max(best[b],best[b-price]+gain)
    return best[cap]


def main():
    seal=load('seal477.json')
    doc=load('results477.json')
    require(doc['seal']==seal and seal['blocks']==6144 and seal['n']==N==16)
    n=seal['blocks']
    cap,need=n//20,(4*n+4)//5
    print('Per label:',n,'cap:',cap,'need:',need)
    for name,counts in partition().items():
        require([sum(c[q]*v for c,v in counts.items()) for q in (0,1)]==[n,n])
        hit=[upper(counts,q,cap) for q in (0,1)]
        print(name,sorted(counts.items()),hit)
        require(max(hit)<need)
    # Independent minimal bound using only the two cohorts with identical
    # operative plans, no dependence on the multiplicity of repeated x.
    twins=sum(doc['pairs'][v+'/bound']['same'] for v in ('same','reserve'))
    require(twins==1536 and n-twins+cap==4915)
    print('Identical pairs:',twins,'upper ignoring repetitions:',n-twins+cap)


if __name__=='__main__':
    main()
