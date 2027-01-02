"""Preserve the 369 singletons on the original input, plus a separate R06 replay."""
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture485b import old,train,PLANS,observed,tags,load,commit,seal_digest,require
from capture401b import inputs
from phase_refine485c import Evidence, METHODS


def step(line,plan,shift,source,product):
    stream = old.Stream(*source)
    observer = product.start()
    before = (None,None)
    for i,(op,k) in enumerate(observed(plan,shift,line)):
        if op is None:
            observer.completed(None)
            before = (None,None)
            yield None
            continue
        base = stream.issue(i,*old.a.request(op))
        _,_,phase,simple = observer.request(op)
        yield op,before,(base,phase,simple)
        stream.finish(k)
        observer.completed(k)
        before = (op,k)


def fit():
    source = old.fit()
    models,meta = train()
    product = models[0][1]
    require(meta['coarse']==load('seal485b.json')['training']['coarse'])
    tables = old.digest([sorted((repr(k),m) for k,m in t.items()) for t in source[1]])
    require(tables==load('seal369.json')['tables'])
    cal = Evidence()
    for name,j,_,_,shift,lines in old.read_set('validation'):
        for seq in lines:
            public = [x[:2] for x in seq]
            for plan in PLANS:
                for key,(_,_,q) in zip(step(public,plan,shift,source,product),seq,strict=True):
                    if key is not None:
                        cal.add(name,j,*key,q)
    method = cal.freeze()
    rules = [sorted((repr(k),v) for k,v in m.items()) for m in method.rows]
    meta = dict(keys=list(map(len,rules)),rules=seal_digest(rules),
                legacy=tables,product=meta['coarse'])
    return source,product,method,meta


def capture(smoke):
    source,product,method,meta = fit()
    docs,pins,prior = [],[],[]
    for name,group,miss,shift,lines in islice(inputs(False),3 if smoke else None):
        out = {}
        for plan in PLANS:
            pair = []
            for line in lines:
                buf = bytearray()
                for key in step(line,plan,shift,source,product):
                    buf.extend(bytes(len(METHODS)) if key is None else method.choose(*key))
                pair.append(buf.hex())
            out[plan] = pair
        result = (name,group,miss,shift,out)
        pins.append(seal_digest((result,lines)))
        prior.append(seal_digest(result))
        docs.append(result)
    require(len(pins)==(3 if smoke else 276))
    return docs,pins,prior,meta


def score(docs,prior):
    data = defaultdict(Counter)
    blocks = defaultdict(Counter)
    width = len(METHODS)
    for d,fp,labeled in zip(docs,prior,islice(inputs(True),len(docs)),strict=True):
        src,group,miss,shift,lines = labeled
        require(d[:4]==labeled[:4] and seal_digest(d)==fp)
        for plan in PLANS:
            groups = [defaultdict(Counter) for _ in METHODS]
            keys = [src+'/'+plan+'/'+m for m in METHODS]
            for side,(line,encoded) in enumerate(zip(lines,d[4][plan],strict=True)):
                raw = bytes.fromhex(encoded)
                require(len(raw)==width*len(line))
                gap = False
                for i,q in enumerate(line):
                    row = raw[i*width:(i+1)*width]
                    b = row[0]
                    target = 1<<q
                    sections = tuple(tags(side,line,i,gap,bool(b)))
                    gap = not b
                    require(gap==(plan=='4/32' and not old.visible(plan,i,shift)))
                    for key,v,by_q in zip(keys,row,groups,strict=True):
                        require(v==b or (b.bit_count()>1 and v.bit_count()==1 and v&b))
                        h = int(v==target)
                        e = int(v!=0 and not v&target)
                        by_q[q].update(n=1,correct=h,excluded=e,missing=int(gap))
                        change = (1,h,e,int(gap),int(h and v!=b),int(e and b&target!=0),
                                  int(v!=b))
                        for part in sections:
                            r = data[key+'/'+part]
                            for col,x in zip(('n','h','e','missing','gain','harm','changed'),change):
                                r[col]+=x
            base = old.valid(groups[0])
            for key,by_q in zip(keys,groups,strict=True):
                ok = old.valid(by_q)
                six = len(by_q)==6
                possible = all(5*x['missing']<=x['n'] for x in by_q.values())
                require(possible or not ok)
                blocks[key].update(n=1,passed=int(ok),six=int(six),pass_six=int(six and ok),
                   gained=int(ok and not base),lost=int(base and not ok),
                   possible=int(possible),possible_six=int(six and possible))
    return dict(totals=data,blocks=blocks)


def audit(d):
    old_rows = load('results485b.json')
    require(d['seal']['methods']==list(METHODS) and d['seal']['blocks']==276)
    for tag in ('totals','blocks'):
        rows = d[tag]
        for k,r in rows.items():
            src,rest = k.split('/',1)
            parts = k.split('/')
            j = -2 if tag=='totals' else -1
            require(parts[j] in METHODS and src in ('r04','r05','r06'))
            parts[j] = 'legacy'
            base = rows['/'.join(parts)]
            parts[j] = 'replicated'
            if src!='r06':
                original = old_rows[tag]['/'.join(parts)]
                for col in ('n','h','e','missing') if tag=='totals' else ('n','passed','six','pass_six'):
                    require(base[col]==original[col])
            require(base['n']==r['n'])
            if tag=='totals':
                require(base['missing']==r['missing'] and r['h']==base['h']+r['gain']
                        and r['e']==base['e']+r['harm']
                        and r['gain']+r['harm']<=r['changed']<=r['n']-base['h']-r['missing'])
            else:
                require(r['passed']==base['passed']+r['gained']-r['lost']
                        and r['passed']<=r['possible']<=r['n'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results485c.json'
    name = 'seal485c.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs,pins,prior,training = capture(smoke)
    if smoke:
        score(docs,prior)
        print('Technical check',len(pins))
        return
    meta = dict(methods=list(METHODS),training=training,forecasts=seal_digest(prior))
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins) and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(docs,prior))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print('485c unchanged legacy answers on all old singletons, original margins reproduced')


if __name__=='__main__':
    main()
