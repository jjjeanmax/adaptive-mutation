"""Cross-source start support and negative control. Aggregate output only."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from random import Random

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture473 import commit,require,seal_digest,load,series,cases,sources,Machine,build
from capture473b import sample_cases
from phase_initial473c import Initial

RULES=('base','forced','enrolled','safe','simple')


def generate(smoke):
    rows=sources()
    for src in ('r04','r05','r06'):
        train=[line for k,line in rows if k[0]!=src]
        models=[Initial(Machine(build(train,direct=v)[0]),train) for v in (False,True)]
        def new(enrolled):
            return [models[int(r=='simple')].start(r,enrolled=enrolled) for r in RULES]
        def decide(actors,op):
            answers=tuple(m.begin(op) for m in actors)
            for m in actors:
                m.finish(None)
            return answers
        def single(op,known):
            return decide(new(known),op)
        first={op:single(op,True) for op in models[0].rows[0]}
        unknown={op:single(op,False) for op in first}
        yield src,'training',[(o,dict(v)) for o,v in sorted(models[0].counts.items())]
        for op in 'CDX':
            yield src,'matched',[(q,op,single(op,True)) for _ in range(96) for q in (0,1)]
        if src!='r06':
            # Reproduce 473b exact prefixes. Consume the same RNG draws as
            # issue() and the executor between cases of a block.
            for _,_,name,mode,block,old,rng in sample_cases(rows,smoke):
                if name!=src:
                    continue
                from capture473b import RULES as previous
                for _ in old:
                    rng.sample(previous,len(previous))
                rng.randrange(1,1<<25)
                rng.choice('CDX')
                for view in rng.sample(('visible','partial'),2):
                    for dest in rng.sample(('a','b'),2):
                        for role in rng.sample((0,1),2):
                            length=1 if view=='partial' else 3-role
                            for _ in range(length):
                                rng.sample(previous,len(previous))
                observers=new(True)
                values=[]
                for i,(q,op) in enumerate(old):
                    v=decide(observers,op)
                    if i==0 or old[i-1][0]!=q:
                        values.append((q,op,v))
                yield src,'pieces',values
        for key,row,lines in series(smoke):
            if key[0]!=src:
                continue
            _,items=cases(row,lines)
            for tokens,times in items:
                observers=new(True)
                whole=[]
                clipped=[]
                assumed=[]
                beginning=[]
                for i,((op,_,_),(t,q)) in enumerate(zip(tokens,times,strict=True)):
                    v=decide(observers,op)
                    whole.append((q,op,v))
                    if op!='G' and not beginning:
                        beginning.append((q,op,v))
                    if i>0 and op!='G':
                        clipped.append((q,op,unknown[op]))
                        assumed.append((q,op,first[op]))
                yield src,'whole',whole
                yield src,'begin',beginning
                yield src,'lost',clipped
                yield src,'false_start',assumed


def score(data,pins):
    rows=defaultdict(Counter)
    info={}
    for (src,tag,items),pin in zip(data,pins,strict=True):
        require(seal_digest((src,tag,items))==pin)
        if tag=='training':
            info[src]={o:{str(q):v for q,v in z.items()} for o,z in items}
            continue
        for q,op,answers in items:
            for a,r in enumerate(RULES):
                m,target=answers[a],1<<q
                h,e=m==target,not m&target
                rows[f'{src}/{tag}/{r}/{q}'].update(
                    n=1,h=int(h),e=int(e),diff=int(m!=answers[0]),
                    added=int(e and (answers[0]&target)!=0),
                    lost=int(not h and answers[0]==target))
    return dict(training=info,rows=rows)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results473c.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal473c.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal473c.json').exists())
    data=list(generate(smoke))
    pins=[seal_digest(record) for record in data]
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES))
        seal=commit(pins,meta,'seal473c.json') if create else load('seal473c.json')
        require(seal['blocks']==len(pins) and seal['observations']==seal_digest(pins))
        require(seal['rules']==list(RULES))
    doc=dict(seal=seal,**score(data,pins))
    if smoke:
        print('technical traces passed')
        return
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


def audit(doc):
    reference=load('results473b.json')['phase']
    for k,r in doc['rows'].items():
        src,tag,rule,q=k.split('/')
        require(0<=r['h']<=r['n']-r['e'] and r['added']<=r['e'])
        if tag=='pieces' and rule=='base':
            old=reference[f'{src}/entry/base/{q}']
            require(all(old[t]==r[t] for t in ('n','h','e')))
    for rule in RULES:
        require(sum(r['n'] for k,r in doc['rows'].items() if '/whole/'+rule+'/' in k)==231656)


if __name__ == '__main__':
    main()
