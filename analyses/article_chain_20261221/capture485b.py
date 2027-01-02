"""Paired, content-only replay of 369. No network, raw export or action."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import islice
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import calibration369 as old
from capture467 import sources, coarse, collapse, refine, load, commit, seal_digest, require
from phase_notice484 import Compiled
from phase_overlap484c import Early
from phase_product485 import Product

PLANS = ('full','4/32','no_status')
METHODS = ('phase','direct','event','simple')
INPUTS = ('coarse','fine')
RULES = ('replicated',) + tuple(f'{s}_{m}' for s in INPUTS for m in METHODS)


def train():
    rows = sources()
    require(len(rows)==144 and sum(len(line) for _,line in rows)==37936)
    models,meta = [],{}
    for view in INPUTS:
        folds = [[collapse(line) if view=='coarse' else line
                  for (name,*_),line in rows if name==src] for src in ('r04','r05')]
        compiled = Compiled(folds)
        machine = Product(compiled)
        transitions = machine.verify(compiled)
        models.append((compiled,machine))
        meta[view] = dict(transitions=transitions,states=len(machine.table),
                          notices=seal_digest(sorted(compiled.map.items())),
                          training=seal_digest(folds))
    return models,meta


def detailed():
    # Keep only canonical operation classes, never raw target identities.
    for path,pin in old.a.PINS.items():
        name = Path(path).stem
        if name not in ('r04','r05'):
            continue
        data = old.safe(old.a.BASE/path).read_bytes()
        require(sha256(data).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(data)):
            if rec['split']=='test':
                lines = [[],[]]
                for x in rec['rows']:
                    side = ('legit','agent').index(x[5])
                    lines[side].append((refine(old.a.operation(x),x[3]),x[4]))
                yield name,lines


def observed(plan,shift,events):
    for i,(op,k) in enumerate(events):
        visible = old.visible(plan,i,shift)
        if plan=='4/32' and not visible:
            yield None,None
        else:
            yield op,k if visible else None


def predict(models,events,original):
    lanes = [(Early(m),t.start()) for m,t in models]
    out = bytearray()
    for (op,status),old_masks in zip(events,original,strict=True):
        if op is None:
            require(old_masks is None and status is None)
            # Old inputs carry an index gap. Only invalidate the one-shot
            # receipt. Neither machine advances on the absent operation.
            for a,b in lanes:
                a.completed(None)
                b.completed(None)
            out.extend(bytes(len(RULES)))
            continue
        masks = [old_masks[2]]
        for (ref,test),symbol in zip(lanes,(coarse(op),op),strict=True):
            z = test.request(symbol)
            require(ref.request(symbol)==z)
            masks.extend(z)
        require(len(masks)==len(RULES) and all(0<u<64 for u in masks))
        out.extend(masks)
        for a,b in lanes:
            a.completed(status)
            b.completed(status)
    return out.hex()


def capture(smoke):
    source,table = old.fit()
    streams = zip(old.forecasts(source,table),old.cases(),detailed(),strict=True)
    models,training = train()
    docs,pins,legacy = [],[],[]
    for saved,coarse_input,(src,fine) in islice(streams,3 if smoke else None):
        name,group,miss,shift,lines = coarse_input
        require(src==name and saved[:4]==[name,group,miss,shift])
        require([[(coarse(o),k) for o,k in seq] for seq in fine]==lines)
        legacy.append(saved)
        forecasts = {}
        for plan in PLANS:
            forecasts[plan] = [predict(models,observed(plan,shift,seq),ref)
                               for seq,ref in zip(fine,saved[4][plan],strict=True)]
        doc = [name,group,miss,shift,forecasts]
        docs.append(doc)
        pins.append(seal_digest(doc))
    original = dict(forecasts=old.digest(legacy),blocks=len(legacy),keys=list(map(len,table)),
                    tables=old.digest([sorted((repr(k),m) for k,m in t.items()) for t in table]),
                    inputs={p:h for p,h in old.a.PINS.items() if not p.endswith('r06.z')})
    if not smoke:
        require(original==load('seal369.json') and len(pins)==60)
    return docs,pins,dict(rules=list(RULES),plans=list(PLANS),training=training,legacy=original)


def tags(side,line,i,gap,present):
    q = line[i]
    change = i and line[i-1]!=q
    yield 'all'
    yield f'q{q}'
    yield 'routine' if not side else 'preparation' if not q else 'incident'
    yield 'start' if not i else 'transition' if change else 'ongoing'
    if gap and present:
        yield 'after_gap'
    if change:
        yield f'transition_q{q}'


def score(docs,pins):
    total,blocks = defaultdict(Counter),defaultdict(Counter)
    archives = Counter()
    facts = islice(old.cases(True),len(docs))
    width = len(RULES)
    for doc,pin,(src,group,miss,shift,labels) in zip(docs,pins,facts,strict=True):
        require(seal_digest(doc)==pin and doc[:4]==[src,group,miss,shift])
        archives[src+'/blocks'] += 1
        archives[src+'/unbound'] += miss
        archives[src+'/positions'] += sum(map(len,labels))
        for plan,output in doc[4].items():
            per = [defaultdict(Counter) for _ in RULES]
            keys = [f'{src}/{plan}/{r}' for r in RULES]
            for side,(line,encoded) in enumerate(zip(labels,output,strict=True)):
                data = bytes.fromhex(encoded)
                require(len(data)==width*len(line))
                gap = False
                for i,q in enumerate(line):
                    row = data[width*i:width*(i+1)]
                    present = bool(row[0])
                    require(all(bool(x)==present for x in row))
                    require(present==(plan!='4/32' or old.visible(plan,i,shift)))
                    sections = list(tags(side,line,i,gap,present))
                    gap = not present
                    target = 1<<q
                    h0 = row[0]==target
                    e0 = present and not row[0]&target
                    for j,v in enumerate(row):
                        h = v==target
                        e = present and not v&target
                        per[j][q].update(n=1,correct=int(h),excluded=int(e))
                        stats = dict(n=1,h=int(h),e=int(e),missing=int(gap),
                                     gain=int(h and not h0),loss=int(h0 and not h),
                                     fixed=int(e0 and not e),harm=int(e and not e0),
                                     changed=int(v!=row[0]))
                        for section in sections:
                            total[keys[j]+'/'+section].update(stats)
            base = old.valid(per[0])
            for key,by_q in zip(keys,per,strict=True):
                ok = old.valid(by_q)
                six = len(by_q)==6
                blocks[key].update(n=1,passed=int(ok),six=int(six),pass_six=int(six and ok),
                    gained=int(ok and not base),lost=int(base and not ok),
                    gained_six=int(six and ok and not base),lost_six=int(six and base and not ok))
    return dict(archives=archives,totals=total,blocks=blocks)


def audit(d):
    previous = load('results369.json')
    require(d['seal']['legacy']==load('seal369.json')==previous['seal'])
    require(d['seal']['blocks']==60 and d['archives']==previous['archives'])
    require(d['seal']['rules']==list(RULES) and d['seal']['plans']==list(PLANS))
    totals,blocks = d['totals'],d['blocks']
    expected,groups = set(),set()
    for key,oldrow in previous['totals'].items():
        if '/replicated/' not in key:
            continue
        for rule in RULES:
            k = key.replace('/replicated/','/'+rule+'/')
            expected.add(k)
            x = totals[k]
            require(x['n']==oldrow['n'] and x['missing']==oldrow['missing'])
            require(x['h']==oldrow['correct']+x['gain']-x['loss'])
            require(x['e']==oldrow['excluded']+x['harm']-x['fixed'])
            require(x['e']+x['h']+x['missing']<=x['n'])
            if rule=='replicated':
                require(not any(x[z] for z in ('gain','loss','fixed','harm','changed')))
    for key,oldrow in previous['blocks'].items():
        if not key.endswith('/replicated'):
            continue
        for rule in RULES:
            k = key.rsplit('/',1)[0]+'/'+rule
            groups.add(k)
            x = blocks[k]
            require(x['n']==oldrow['n'] and x['six']==oldrow['six'])
            require(x['passed']==oldrow['passed']+x['gained']-x['lost'])
            require(x['pass_six']==oldrow['pass_six']+x['gained_six']-x['lost_six'])
            if rule=='replicated':
                require(all(x[z]==v for z,v in oldrow.items()))
    require(expected==set(totals) and groups==set(blocks))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results485b.json'
    name = 'seal485b.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs,pins,meta = capture(smoke)
    if smoke:
        score(docs,pins)
        print('Technical check',len(pins))
        return
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins))
    require(all(seal[key]==v for key,v in meta.items()))
    doc = dict(seal=seal,**score(docs,pins))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print('485b replay matches seal369, results369 and the paired comparison')


if __name__=='__main__':
    main()
