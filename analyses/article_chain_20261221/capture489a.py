"""Audit 485C and compare line-level evidence on the same six-phase inputs."""
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture485c as ref
from capture485c import old, inputs, PLANS, load, commit, seal_digest, require
from phase_line489 import learn, Evidence, refine

METHODS = ('base','mixed','local','profile','direct')
SEAL = 'seal489a.json'
RESULT = 'results489a.json'


def fit():
    source, product, method, meta = ref.fit()
    require(meta == load('seal485c.json')['training'])
    by_name = defaultdict(list)
    for name, _, _, _, _, lines in old.read_set('train'):
        by_name[name].extend([[(op,q) for op,_,q in line] for line in lines])
    require(set(by_name) == {'r04','r05'})
    tables = tuple(learn(by_name[a]) for a in ('r04','r05'))
    frozen = [sorted((repr(key),value.hex()) for key,value in m.items()) for m in tables]
    return (source,product,method,tables), dict(previous=meta, profile=seal_digest(frozen),
        train=seal_digest(by_name), count=sum(len(line) for rows in by_name.values() for line in rows))


def predict(line,plan,shift,models,check=None):
    source, product, method, tables = models
    out = bytearray()
    profile = Evidence(tables)
    for key in ref.step(line,plan,shift,source,product):
        if key is None:
            profile.observe(None)
            out.extend(bytes(len(METHODS)))
            if check is not None:
                check.extend(bytes(len(ref.METHODS)))
            continue
        op, before, masks = key
        vote = profile.observe(op)
        old_masks = method.choose(*key)
        if check is not None:
            check.extend(old_masks)
        base = old_masks[ref.METHODS.index('joint')]
        _, event, direct = masks
        out.extend((base,*refine(base,event,direct,op,vote,before),direct))
    return bytes(out)


def capture(smoke):
    models, meta = fit()
    docs, pins, decisions, checks, controls = [], [], [], [], []
    for src,group,miss,shift,lines in islice(inputs(False),3 if smoke else None):
        out, prev = {}, {}
        for plan in PLANS:
            pair, check = [], []
            for line in lines:
                buf = bytearray()
                pair.append(predict(line,plan,shift,models,buf).hex())
                check.append(buf.hex())
            out[plan], prev[plan] = pair, check
        doc = (src,group,miss,shift,out)
        control = (*doc[:4],prev)
        controls.append(seal_digest(control))
        checks.append(seal_digest((control,lines)))
        decisions.append(seal_digest(doc))
        pins.append(seal_digest((doc,lines)))
        docs.append(doc)
    if not smoke:
        old_seal = load('seal485c.json')
        require(len(docs) == old_seal['blocks'] == 276 and
                seal_digest(controls) == old_seal['forecasts'] and
                seal_digest(checks) == old_seal['observations'])
    return docs, pins, decisions, meta


def counts(m,q):
    return int(m == 1<<q), int(bool(m) and not m & (1<<q))


def score(docs,prior):
    bins = Counter()
    blocks, totals = defaultdict(Counter), defaultdict(Counter)
    for doc, pin, case in zip(docs,prior,islice(inputs(True),len(docs)),strict=True):
        src, _, _, shift, lines = case
        require(doc[:4] == case[:4] and seal_digest(doc) == pin)
        for plan in PLANS:
            prefix = src+'/'+plan+'/'
            groups = [defaultdict(Counter) for _ in METHODS]
            local = Counter()
            for side,(line, encoded) in enumerate(zip(lines,doc[4][plan],strict=True)):
                raw = bytes.fromhex(encoded)
                require(len(raw) == len(line)*len(METHODS))
                gap = False
                for i,q in enumerate(line):
                    row = raw[i*len(METHODS):(i+1)*len(METHODS)]
                    present = bool(row[0])
                    require(all(bool(x)==present for x in row) and
                        present == (plan!='4/32' or old.visible(plan,i,shift)))
                    require(all(x==row[0] or x.bit_count()==1 and x & row[0] and
                                row[0].bit_count()>1 for x in row[1:-1]))
                    sections = tuple(ref.tags(side,line,i,gap,present))
                    bins[prefix,sections,q,row] += 1
                    local[q,row] += 1
                    gap = not present
            for (q,row), n in local.items():
                for m, by_q in zip(row,groups,strict=True):
                    h,e = counts(m,q)
                    by_q[q].update(n=n,correct=n*h,excluded=n*e,missing=n*int(not m))
            base = old.valid(groups[0])
            for method, by_q in zip(METHODS, groups,strict=True):
                ok = old.valid(by_q)
                six = len(by_q)==6
                possible = all(5*x['missing']<=x['n'] for x in by_q.values())
                require(possible or not ok)
                blocks[prefix+method].update(n=1,passed=int(ok),six=int(six),
                    pass_six=int(six and ok),gain=int(ok and not base),loss=int(base and not ok),
                    possible=int(possible),possible_six=int(six and possible))
    for (prefix,sections,q,row),n in bins.items():
        h0,e0 = counts(row[0],q)
        for method,m in zip(METHODS,row,strict=True):
            h,e = counts(m,q)
            values=dict(n=n,h=n*h,e=n*e,missing=n*int(not m),gain=n*h*(1-h0),
                        loss=n*h0*(1-h),harm=n*e*(1-e0),fixed=n*e0*(1-e),
                        changed=n*int(m!=row[0]))
            for tag in sections:
                totals[prefix+method+'/'+tag].update(values)
    return dict(blocks=blocks,totals=totals)


def audit(doc):
    seal=doc['seal']
    require(seal==load(SEAL) and seal['blocks']==276 and seal['methods']==list(METHODS))
    old_doc=load('results485c.json')
    require(seal['training']['previous']==old_doc['seal']['training'])
    for src in ('r04','r05','r06'):
        for plan in PLANS:
            key=src+'/'+plan+'/'
            refblock=old_doc['blocks'][key+'joint']
            for meth in METHODS:
                block=doc['blocks'][key+meth]
                require(all(block[k]==refblock[k] for k in ('n','six','possible','possible_six')))
                require(block['passed']==refblock['passed']+block['gain']-block['loss'])
                require(block['passed']<=block['possible'] and
                        block['pass_six']<=min(block['passed'],block['possible_six']))
                if meth=='base':
                    require(block['pass_six']==refblock['pass_six'] and not block['loss']+block['gain'])
    for path,t in doc['totals'].items():
        parts=path.split('/')
        meth,tag=parts[-2:]
        parts[-2]='joint'
        base=old_doc['totals']['/'.join(parts)]
        require(all(t[k]==base[k] for k in ('n','missing')))
        require(t['h']==base['h']+t['gain']-t['loss'] and t['e']==base['e']+t['harm']-t['fixed'])
        require(t['h']+t['e']+t['missing']<=t['n'])
        if meth!='direct':
            require(t['loss']==t['fixed']==0 and t['harm']+t['gain']<=t['changed'])
        if meth=='base':
            require(t['changed']==0)
        if tag=='all':
            for split in (tuple('q'+str(i) for i in range(6)),
                          ('routine','incident','preparation'),('start','ongoing','transition')):
                rows=[doc['totals'].get(path[:-3]+s,{}) for s in split]
                require(all(v==sum(r.get(k,0) for r in rows) for k,v in t.items()))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    mode=sys.argv[1]
    result=HERE/RESULT
    if mode=='--audit':
        audit(load(RESULT))
        return
    create=mode=='--collect'
    if create:
        require(not result.exists() and not (HERE/SEAL).exists())
    docs,pins,prior,training=capture(mode=='--smoke')
    if mode=='--smoke':
        score(docs,prior)
        print('Technical check',len(pins))
        return
    meta=dict(methods=list(METHODS),training=training,forecasts=seal_digest(prior))
    seal=commit(pins,meta,SEAL) if create else load(SEAL)
    require(seal['observations']==seal_digest(pins) and all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(docs,prior))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(RESULT)==doc)
    print('489A: reproduced 485C fingerprints and verified all changes')


if __name__=='__main__':
    main()
