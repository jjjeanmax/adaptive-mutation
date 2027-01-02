"""Audit which two-symbol collisions account for 482B. No per-task output."""
from collections import Counter
import sys
from capture482b import samples,material,require,trained,load
from phase_bit482 import History


def audit():
    model=trained()
    support=Counter()
    counts=Counter()
    ref=load('results482b.json')['paired']
    for src,public,raw,stop in material(False):
        if src!='r06':
            continue
        for kind,q,item in samples(public,raw,stop):
            if kind not in ('same','different'):
                continue
            op,((prior,k0),(other,k1)),_,_=item
            require(prior==other and len(prior)==1 and (k0==k1)==(kind=='same'))
            require(k0 is not None and k1 is not None)
            h=model.append(History(),prior)
            if kind=='different':
                support[q,prior,op,k0,k1]+=1
            for policy in ('ask','value','fixed'):
                key=model.question(h,op,policy)
                for rule in ('phase','direct'):
                    x,y=(model.predict(h,op,rule,key,None if key is None else code==key)
                         for code in (k0,k1))
                    name=f'{kind}/{policy}_{rule}/q{q}'
                    counts[name,'n']+=1
                    counts[name,'h']+=int(x==1 and y==1<<q)
                    counts[name,'e']+=int(not x&1 or not y&(1<<q))
                    counts[name,'unequal']+=int(x!=y)
    require(support=={(1,'X','G',404,401):95,(1,'C','G',200,401):85,
                      (3,'O','C',401,200):88})
    for key,row in ref.items():
        kind,r,q=key.split('/')
        if kind in ('same','different') and r.startswith(('ask_','fixed_','value_')):
            require(all(row[f]==counts[key,f] for f in ('n','h','e','unequal')))
    print('Same/different nonempty histories, outcomes checked against 482B')
    for key,n in sorted(support.items()):
        print('phase, prior, op, prior statuses, pairs',*key,n)


if __name__=='__main__':
    require(sys.argv[1:]==['--verify'])
    audit()
