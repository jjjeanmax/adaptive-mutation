"""Cross-check a serial postprocessor. Replays historical categories only."""
from concurrent.futures import ProcessPoolExecutor
from itertools import groupby
from pathlib import Path
import json
import os
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335 as z
from capture335 import check, digest, cap
import phase_request_confirmed_chain as chain

MODES = ('bywork/none','continuation','evidence','chain','link','linked')
BASE = MODES[0]
PRIOR = ('physical/all',BASE,'link')
D = Path('G:/dissertation/Lab02/series336').resolve(strict=True)
OLD = Path('F:/claude-checks/review-20261230/lab02')
ROOT = (HERE.parents[2]/'.local-eve-recovery/loopback-entity-prepared-20261105-review-03')
check(ROOT.resolve(strict=True).drive.upper()==D.drive.upper()=='G:')
os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
F = D/'forecasts336b.json'
SEAL = HERE/'seal336b.json'


def pins():
    seal = json.loads((HERE/'seal335.json').read_bytes())
    check(z.pins(D,OLD)==seal['code'] and digest(D.parent/'series335'/'forecasts335.json')==seal['forecasts'])
    mod = Path(chain.__file__)
    return {p.name:digest(p) for p in (mod,mod.parent/'tests'/('test_'+mod.name),
            HERE/'PLAN336B.md',Path(__file__),HERE/'score336b.py',HERE/'seal335.json')}


def fac():
    prior = z.factories(D)
    base = prior[BASE]
    link = prior['link']
    return {BASE:base,'continuation':lambda:chain.Chain(base(),evidence=False),
            'evidence':lambda:chain.Chain(base(),continuation=False),
            'chain':lambda:chain.Chain(base()),'link':link,'linked':lambda:chain.Chain(link())}


def more():
    # Keep every R06 recording with a complete ordered chain, including a failed last OPEN.
    records = json.loads(zlib.decompress((OLD/'r06.z').read_bytes()))
    for i,r in enumerate(records):
        ordinary = [x for x in r['rows'] if x[5]=='legit']
        tasks = [x for x in r['rows'] if x[5]=='agent']
        groups = [(q,list(g)) for q,g in groupby(tasks,lambda x:x[6])]
        for j in range(len(groups)-4):
            if [x[0] for x in groups[j:j+5]]!=[1,2,3,4,5]:
                continue
            sections = [ordinary]+[x[1] for x in groups[j:j+5]]
            check(r['split']=='held_out_test' and all(x[6]==0 for x in ordinary))
            check(len(sections[2])>=2 and all(x[4]!=200 for x in sections[2][:-1]))
            h = sections[4]
            sections[4] = [x for a,b in zip(h,h[1:]) if (z.p.v.h.subtype(a[3]),
                           z.p.v.h.subtype(b[3]))==('H','J') for x in (a,b)]
            check(all(len(g)>=2 for g in sections))
            yield str(i),sections
            break


def varied(offset,sections):
    # Step and duration in ms. The two fixed rotations are coprime to lengths 7 and 5.
    gaps = (55,320,75,220,95,160,50)
    lengths = (1200,1800,3900,2400,1600)
    line = []
    tick = offset*31+1
    j = start = 0
    bounds = []
    for q in range(1,6):
        bounds.append(start)
        end = start+lengths[(q-1+offset)%5]
        group = []
        while tick<end:
            group.append(tick)
            tick += gaps[(offset+j)%7]
            j += 1
        if q==4 and len(group)%2:
            group.pop()
        g = sections[q]
        check(len(group)>=2)
        for k,t in enumerate(group):
            row = (g[-1] if k==len(group)-1 else g[k%(len(g)-1)]) if q==2 else g[k%len(g)]
            line.append((t*12,q,row))
        start = end
    plain = [(t,0,sections[0][j%len(sections[0])]) for j,(t,_,_) in enumerate(line)]
    return (plain,line),bounds


def control(sections,models):
    # Existing q1 prefix followed by an OPEN. The hidden routine twin has exactly
    # the same history at decision time. No synthetic task id enters the model.
    seq = sections[1]+sections[2][:1]
    inputs = z.inputs((1200*i,None,x) for i,x in enumerate(seq))
    frames = list(z.c.old_events(inputs))
    result = {}
    check(frames[-1][0][1].kind==chain.OPEN)
    for k,f in models.items():
        model = f()
        for frame in frames[:-1]:
            z.predict(model,frame)
        ev,sub = frames[-1][:2]
        result[k] = model.issue(ev,subtype=sub)
        check(not model.disabled and 1<=result[k]<=63)
    return result


def job(index):
    models = fac()
    if index<12:
        path = tuple(z.c.ZIPS)[index//4]
        stock = z.factories(D)['physical/all']
        return Path(path).stem,z.c.archive(OLD,path,index%4,dict(models,stock=stock,**{'physical/all':stock}))
    if index==12:
        return 'original',z.synthetic(OLD,models)
    if index==13:
        return 'r08b',{str(i):{k:z.c.c.intact(list(z.p.streams(rec,i,'clean')),f)
                               for k,f in models.items()}
                       for i,rec in enumerate(cap.a.ARCH.m.source(ROOT))}
    out = {}
    for j,(name,sections) in enumerate(more()):
        if j%4!=index-14:
            continue
        row = {'control':control(sections,models)}
        for offset in range(3):
            pair,_ = varied(offset,sections)
            for drop in (0,1):
                key = str(offset)+'/'+str(drop)
                row[key] = z.replay(pair,models,drop,0)
                check(row[key]==z.replay(pair,models,drop,1))
        out[name] = row
    return 'varied',out


def verify(r):
    old = json.loads((D.parent/'series335'/'forecasts335.json').read_bytes())
    for name in z.OLD:
        check(r[name].keys()==old[name].keys())
        for i,methods in r[name].items():
            check(all(methods[k]==old[name][i][k] for k in PRIOR))
    check(len(r['varied'])==36)
    for key in ('r08b','grid','twins'):
        check(r[key].keys()==old[key].keys())
        for i,methods in r[key].items():
            check(all(methods[k]==old[key][i][k] for k in (BASE,'link')))


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for name,part in pool.map(job,[12,13,14,15,16,17,*range(12)]):
            print(name,len(part),flush=True)
            if name=='original':
                results['grid'],results['twins'] = part
                continue
            target = results.setdefault(name,{})
            check(not set(target).intersection(part))
            target.update(part)
    buf = json.dumps(results,separators=(',',':'),sort_keys=True).encode()
    verify(json.loads(buf))
    check(before==pins())
    with F.open('xb') as f:
        f.write(buf)
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
