"""Paired synthetic stress using only training templates. No wall-clock claim."""
from collections import Counter,defaultdict
from itertools import groupby,product
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture463d import archive,c,commit,learn,load,require,seal_digest,stepper
from phase_prerequisite464b import Counts,Parallel,METHODS

MODES = ('full','after','before')
ORDERS = ('serial','overlap')
SOURCES = ('r04','r05')
REPLICATES = 3


def source_rows():
    for path in c.a.PINS:
        if 'r06' not in path:
            p = c.a.BASE/path
            require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    rows = list(archive(True,True))
    require(len(rows)==144 and sum(len(r) for _,r in rows)==37936)
    require(set(k[0] for k,line in rows)==set(SOURCES))
    return rows


def fragments(lines):
    buckets = [[] for _ in range(6)]
    for line in lines:
        for q,grp in groupby(line,key=lambda z:z[2]):
            segment = [(o,s) for o,s,_ in grp]
            if q==0:
                if len(segment)>=56 and segment[0][0]=='G':
                    buckets[0].append(segment)
                continue
            h = segment[-8:]
            if len(h)<8 or q==1 and h[-1][0]!='G':
                continue
            if q==2 and (h[-1][1]!=200 or any(op!='O' for op,s in h)):
                continue
            if q==4 and ''.join(o for o,s in h)!='HJ'*4:
                continue
            if q>=3 and any(s!=200 for _,s in h):
                continue
            buckets[q].append(h)
    require(all(buckets))
    return buckets


def templates(rows,smoke):
    for src in SOURCES:
        b = fragments([line for key,line in rows if key[0]==src])
        for rep in range(1 if smoke else REPLICATES):
            rng = Random(f'464b/{src}/{rep}')
            before,after,other = rng.sample(b[0],3)
            chosen = [rng.choice(bucket) for bucket in b[1:]]
            # The arrival order sequence is shared across all lengths.
            order = [(rng.randrange(2),rng.randrange(2)) for _ in range(56)]
            target = (rep+SOURCES.index(src))%2
            for sizes in product((2,8),repeat=5):
                chunks = [before[:3],*(h[-n:] for h,n in zip(chosen,sizes,strict=True)),after[:6]]
                labels = [q for q,part in zip((0,1,2,3,4,5,0),chunks,strict=True) for x in part]
                lane = [x for part in chunks for x in part]
                lines = [other[:len(lane)],other[:len(lane)]]
                lines[target] = lane
                for schedule in ORDERS:
                    events = []
                    for i,(a,b1) in enumerate(order[:len(lane)]):
                        def registration(j):
                            return (None,*lines[j][i])
                        def callback(j):
                            return (j,None,lines[j][i][1])
                        if schedule=='overlap' and i%2==0:
                            events.extend((registration(a),registration(1-a),callback(b1),callback(1-b1)))
                        else:
                            events.extend((registration(a),callback(a),registration(1-a),callback(1-a)))
                    yield (src,rep,sizes,schedule),events,target,labels
                if smoke and sizes==(2,2,2,8,2):
                    break


def project(events,step,counter,mode):
    state = Parallel(step,counter)
    predictions = [[],[]]
    for lane,op,code in events:
        lost = lane is not None and len(predictions[lane])%5==4
        if mode=='before' and lost:
            code = None
        pred = state.feed(lane,op,code,forget=mode=='after' and lost)
        if lane is not None:
            predictions[lane].append(pred)
    state.finish()
    return predictions,state.peak,state.overflow


def capture(smoke):
    rows = source_rows()
    fits = {}
    for src in SOURCES:
        fit = [line for key,line in rows if key[0]!=src]
        require(len(fit)==72)
        fits[src] = stepper(learn(fit)[-1]),Counts(fit)
    pins,records = [],[]
    for key,events,_,_ in templates(rows,smoke):
        pred = {mode:project(events,*fits[key[0]],mode) for mode in MODES}
        pins.append(seal_digest((key,events,pred)))
        records.append((key,zlib.compress(json.dumps(pred,separators=(',',':')).encode(),1)))
    require(len(pins)==(12 if smoke else 2*REPLICATES*32*2))
    return records,pins,rows


def score(records,pins,training,smoke):
    detail = defaultdict(Counter)
    controls = defaultdict(Counter)
    depth = defaultdict(Counter)
    for (saved,raw),pin,(key,events,target,labels) in zip(
            records,pins,templates(training,smoke),strict=True):
        src,rep,lengths,order = key
        out = json.loads(zlib.decompress(raw))
        require(key==saved and seal_digest((key,events,out))==pin)
        for mode,(lanes,peak,overflow) in out.items():
            size = depth[f'{order}/{mode}']
            size.update(n=1,overflow=int(overflow))
            size['peak'] = max(size['peak'],peak)
            focus = lanes[target]
            require(len(focus)==len(lanes[1-target])==len(labels))
            for j,name in enumerate(METHODS):
                root = f'{src}/{order}/{mode}/{name}'
                a = controls[root]
                other = [v[j] for v in lanes[1-target]]
                a.update(n=len(other),h=sum(m==1 for m in other),e=sum(not m&1 for m in other),
                         sessions=1,any_e=int(any(not m&1 for m in other)))
                for q,idx in groupby(range(len(labels)),key=lambda i:labels[i]):
                    pos = list(idx)
                    if q==0 and pos[0]==0:
                        init = controls[f'initial/{root}']
                        init.update(n=len(pos),h=sum(focus[i][j]==1 for i in pos),
                                    e=sum(not focus[i][j]&1 for i in pos))
                        continue
                    bit = 1<<q
                    cases = [focus[i][j] for i in pos]
                    require(all(0<m<=63 for m in cases))
                    h = sum(m==bit for m in cases)
                    e = sum(not m&bit for m in cases)
                    prior = [focus[i][0] for i in pos]
                    clean = h>0 and not e
                    old = bit in prior and all(m&bit for m in prior)
                    # Identical requests are also interpreted as a routine
                    # task. This negative control is not a second sample.
                    row = detail[f'{root}/{len(pos)}/q{q}']
                    row.update(n=len(pos),h=h,e=e,w=1,first=int(cases[0]==bit),
                               excluded=int(not cases[0]&bit),any_e=int(e>0),clean=int(clean),
                               gain=int(clean and not old),lost=int(old and not clean),
                               twin_h=sum(m==1 for m in cases),twin_e=sum(not m&1 for m in cases),
                               twin_first=int(cases[0]==1),twin_excluded=int(not cases[0]&1),
                               paired=int(cases[0]==1 and cases[0]==bit))
    totals = defaultdict(Counter)
    for key,row in detail.items():
        src,sched,mode,name,n,q = key.split('/')
        totals[f'{sched}/{mode}/{name}/{q}'].update(row)
    return dict(detail=detail,archive=totals,other=controls,depth=depth)


def audit(doc,smoke=False):
    runs = 6 if smoke else REPLICATES*64
    for order,mode in product(ORDERS,MODES):
        d = doc['depth'][f'{order}/{mode}']
        require(d['n']==runs and d['overflow']<=runs and 1<=d['peak']<=1024)
        for rule in METHODS:
            for q in range(6):
                rec = doc['archive'][f'{order}/{mode}/{rule}/q{q}']
                base = doc['archive'][f'{order}/{mode}/supported/q{q}']
                require(rec['w']==runs and rec['n']==base['n'])
                require(rec['h']+rec['e']<=rec['n'] and rec['first']+rec['excluded']<=runs)
                require(rec['twin_h']+rec['twin_e']<=rec['n'])
                require(rec['clean']+rec['any_e']<=runs)
                require(rec['clean']-base['clean']==rec['gain']-rec['lost'])
                if q:
                    require(rec['paired']==0 and rec['h']<=rec['twin_e'] and rec['twin_h']<=rec['e'])
                else:
                    require(rec['h']==rec['twin_h'] and rec['e']==rec['twin_e'])
                parts = (6,) if q==0 else (2,8)
                for k,v in rec.items():
                    require(v==sum(doc['detail'].get(f'{src}/{order}/{mode}/{rule}/{n}/q{q}',{}).get(k,0)
                                   for n in parts for src in SOURCES))
                if not smoke:
                    require(rec['n']==runs*(6 if q==0 else 5))
            for src in SOURCES:
                require(doc['other'][f'{src}/{order}/{mode}/{rule}']['sessions']==runs//2)
                require(doc['other'][f'initial/{src}/{order}/{mode}/{rule}']['n']==3*runs//2)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results464b.json'
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal464b.json'))
        audit(doc)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal464b.json').exists())
    smoke = mode=='--smoke'
    records,pins,training = capture(smoke)
    if smoke:
        audit(score(records,pins,training,True),True)
        print('training shapes checked',len(records))
        return
    meta = dict(rules=list(METHODS),modes=list(MODES),replicates=REPLICATES)
    seal = commit(pins,meta,'seal464b.json') if mode=='--collect' else load('seal464b.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,training,False))
    audit(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print([doc['archive'][f'overlap/before/{name}/q5']['clean'] for name in METHODS])


if __name__=='__main__':
    main()
