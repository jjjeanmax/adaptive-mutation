"""Same inputs and ordered prefixes as 489A and 489C. Aggregate results only."""
from pathlib import Path
from itertools import islice
from collections import Counter
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture489a as a
import capture489c as c
from capture489a import inputs, load, commit, seal_digest, require, Evidence, refine, ref
from phase_bounded489d import Guard

FILE, SEAL = 'results489d.json','seal489d.json'
# Retain the old controls and substitute only the local ablation column.
INDEX = a.METHODS.index('local')
NAMES = ['bounded' if x=='local' else x for x in a.METHODS]


def forecast(line,plan,shift,models):
    source, product, method, tables = models
    old, new = Evidence(tables), Guard(tables)
    buf, changed = bytearray(),bytearray()
    for key in ref.step(line,plan,shift,source,product):
        if key is None:
            old.observe(None)
            require(new.issue(None,0,(None,None))==0)
            row = (0,)*len(NAMES)
            limited = 0
        else:
            op, previous, masks = key
            base = method.choose(*key)[ref.METHODS.index('joint')]
            _, event, direct = masks
            row = (base,*refine(base,event,direct,op,old.observe(op),previous),direct)
            limited = new.issue(op,base,previous)
            require(limited==base or (base.bit_count()>1 and limited.bit_count()==1
                                      and limited & base))
        buf.extend(row)
        changed.extend((*row[:INDEX],limited,*row[INDEX+1:]))
    return buf.hex(), changed.hex()


def capture(smoke):
    models, meta = a.fit()
    docs, pins, prior, controls = [], [], [], []
    require(load(a.SEAL)['training']==load(c.SEAL)['training']==meta)
    for src,kind,miss,shift,lines in islice(inputs(False),3 if smoke else None):
        tag = src,kind,miss,shift
        before, after = {},{}
        for plan in a.PLANS:
            pair = [forecast(line,plan,shift,models) for line in lines]
            for i, out in enumerate((before,after)):
                out[plan] = [row[i] for row in pair]
        originals, revised, used = [], [], []
        for side,line in enumerate(lines):
            if not line:
                continue
            head, tail = line[:c.LIMIT], lines[1-side][-c.LIMIT:]
            used.append((tail,head))
            m = len(tail)
            window, alt = {},{}
            for plan in c.PLANS:
                left,right = forecast(tail+head,plan,(shift-m)%32,models)
                cut = 2*c.WIDTH
                for out, seq, joined in ((window,before,left),(alt,after,right)):
                    reset = seq[plan][side][:cut*len(head)]
                    out[plan] = (reset,joined[cut*m:])
                    require(m or out[plan][0]==out[plan][1])
            originals.append((m,window))
            revised.append((m,alt))
        ctrl = (*tag,before),(*tag,originals)
        controls.append([seal_digest((d,x)) for d,x in zip(ctrl,(lines,used),strict=True)])
        doc = (*tag,after),(*tag,revised)
        docs.append(doc)
        prior.append(tuple(map(seal_digest,doc)))
        pins.append(seal_digest((doc,lines)))
    if not smoke:
        for i,k in enumerate((a.SEAL,c.SEAL)):
            require(seal_digest([r[i] for r in controls])==load(k)['observations'])
    return docs,pins,prior,meta


def name(k):
    return k.replace('/local','/bounded')


def score(docs,prior):
    parts = {}
    for i, (mod,label) in enumerate(((a,'whole'),(c,'prefix'))):
        data = mod.score([row[i] for row in docs],[row[i] for row in prior])
        prev = load((a.RESULT,c.FILE)[i])
        for table in ('totals','blocks'):
            for key,stats in data[table].items():
                require('/local' in key or stats==prev[table][key])
            data[table] = {name(k):v for k,v in data[table].items() if '/local' in k}
        parts[label]=data
    return parts


def audit(doc):
    require(doc['seal']==load(SEAL) and doc['seal']['methods']==NAMES and
            doc['seal']['training']==load(c.SEAL)['training']==load(a.SEAL)['training'])
    for mod, label, file in ((a,'whole',a.RESULT),(c,'prefix',c.FILE)):
        old = load(file)
        for t in ('totals','blocks'):
            keys = [k for k in old[t] if '/local' in k]
            require(set(map(name,keys))==set(doc[label][t]))
            for k in keys:
                old[t][k] = doc[label][t][name(k)]
        mod.audit(old)
    require(doc['prefix']['design']==load(c.FILE)['design'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    action = sys.argv[1]
    if action=='--audit':
        audit(load(FILE))
        return
    create = action=='--collect'
    if create:
        require(not (HERE/FILE).exists() and not (HERE/SEAL).exists())
    docs,pins,prior,training = capture(action=='--smoke')
    if action=='--smoke':
        for i,mod in enumerate((a,c)):
            mod.score([r[i] for r in docs],[r[i] for r in prior])
        print('Checked aggregate calculation on three records')
        return
    meta=dict(methods=NAMES,training=training,forecasts=seal_digest(prior))
    seal=commit(pins,meta,SEAL) if create else load(SEAL)
    require(seal['observations']==seal_digest(pins) and all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(docs,prior))
    audit(doc)
    if create:
        with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(FILE)==doc)
    print('489D: both original forecasts and prefix comparisons checked')


if __name__=='__main__':
    main()
