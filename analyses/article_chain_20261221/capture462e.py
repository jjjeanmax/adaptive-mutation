"""Paired replay with correlated assignment histories, no retrospective correction."""
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture462d import (archive, audit, c, commit, learn, load, MODES, observe,
                         Prior, require, score, seal_digest, SIGNALS)

ARMS = ('all','any')
EMPTY = ((),(),0,0,False)


def make_step(retained):
    @lru_cache(maxsize=16384)
    def step(state,op,code):
        p = Prior(retained)
        p.log.recent,p.log.prep,p.chain,p.direct,p.single = state
        q = p.begin(op)
        p.finish(code)
        return (p.log.recent,p.log.prep,p.chain,p.direct,p.single),q,p.prepare()
    return step


def insert(pair,i,value):
    return (pair[0],value) if i else (value,pair[1])


def replay(events,step,drop):
    pool = {((None,None),(EMPTY,EMPTY))}
    table = [[[],[]] for _ in ARMS]
    counts = Counter()
    for t,i,op,code in events:
        new = set()
        if i is None:
            for wait,states in pool:
                for j,pending in enumerate(wait):
                    if pending is None:
                        new.add((insert(wait,j,(op,code)),states))
        else:
            ignored = drop and len(table[0][i])%5==4
            q = 0
            flags = set()
            for wait,states in pool:
                v = wait[i]
                if v and v[1]==code:
                    s,mask,f = step(states[i],v[0],None if ignored else code)
                    new.add((insert(wait,i,None),insert(states,i,s)))
                    q |= mask
                    flags.add(f)
            require(flags and q)
            counts.update(receipts=1,disagreement=int(len(flags)>1))
            for lanes,check in zip(table,(all,any),strict=True):
                saved = lanes[i]
                prev = saved[-1][2] if saved else (None,)*3
                since = tuple((old if old is not None else t) if check(values) else None
                              for old,values in zip(prev,zip(*flags,strict=True),strict=True))
                saved.append((t,q,since))
        require(0<len(new)<=512)
        pool = new
        counts['peak'] = max(counts['peak'],len(pool))
    require(all(wait==(None,None) for wait,states in pool))
    return table,counts


def sanity():
    def vote(h,op):
        return {'H':16,'G':1,'C':8,'O':4}[op]
    a = [(0,None,'H',200),(1,None,'G',200),(2,0,None,200),(3,1,None,200)]
    test,counts = replay(a,make_step(vote),False)
    require(test[0][0]==[(2,17,(None,)*3)] and test[1][1]==[(3,17,(None,None,3))])
    require(counts['disagreement']==2 and counts['peak']==2)
    a += [(4,None,'H',200),(5,0,None,200)]
    test,_ = replay(a,make_step(vote),False)
    require(test[0][0][-1][2][-1]==5 and test[1][0][-1][2][-1]==2)
    # A callback on either lane can rule out the other assignment.
    a = [(0,None,'H',200),(1,None,'O',401),(2,1,None,401),(3,0,None,200)]
    test,_ = replay(a,make_step(vote),False)
    require(test[0]==test[1] and test[0][0][0]==(3,16,(None,None,3)))


def capture(smoke):
    train = [line for _,line in archive(True,True)]
    require(sum(map(len,train))==37936)
    step = make_step(learn(train)[-1])
    records,pins,stats = [[],[]],[[],[]],{m:Counter() for m in MODES}
    for src,_,r,_ in c.inputs(smoke):
        key = (src,r['run_id'])
        events = list(observe(r))
        tables = []
        for m in MODES:
            result,n = replay(events,step,m=='loss')
            stats[m].update(receipts=n['receipts'],disagreement=n['disagreement'])
            stats[m]['peak'] = max(stats[m]['peak'],n['peak'])
            tables.append(result)
        for j,pred in enumerate(zip(*tables,strict=True)):
            pins[j].append(seal_digest((key,events,pred)))
            records[j].append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(all(len(p)==(72 if smoke else 276) for p in pins))
    return records,pins,stats


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results462e.json'
    smoke = mode=='--smoke'
    sanity()
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal462e.json'))
        for name in ARMS:
            audit(saved[name],False)
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal462e.json').exists())
    records,pins,stats = capture(smoke)
    both = list(zip(*pins,strict=True))
    if not smoke:
        meta = dict(rules=list(SIGNALS),arms=list(ARMS))
        seal = commit(both,meta,'seal462e.json') if mode=='--collect' else load('seal462e.json')
        require(seal['blocks']==len(both) and seal['observations']==seal_digest(both))
    doc = dict(states=stats)
    for name,recs,seq in zip(ARMS,records,pins,strict=True):
        doc[name] = score(recs,seq,smoke)
        audit(doc[name],smoke)
    require(doc['all']['stages']==doc['any']['stages'])
    if smoke:
        print('training checks passed')
        return
    doc['seal'] = seal
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['states'],doc['all']['signals']['all/full/chain'])


if __name__=='__main__':
    main()
