"""Passive retiming of archived categories only. No clients or network traffic."""
from concurrent.futures import ProcessPoolExecutor
from itertools import groupby, product
from pathlib import Path
import json
import os
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334c as c
from capture334 import cap, check, digest, p
from phase_request_independent import Worker
from phase_request_task_start import Task, Start
import phase_request_witnessed_gap as witness

BASE = 'physical/all'
ARMS = (BASE,'physical/none','bywork/none','link','guard')
OLD = ('r04','r05','r06')


def pins(directory,old):
    prior = directory.parent/'series334'
    seal = json.loads((HERE/'seal334c.json').read_bytes())
    check(c.pins(prior,old)==seal['code'] and digest(prior/'forecasts334c.json')==seal['forecasts'])
    ref = directory.parent/'series333'/'forecasts333.json'
    check(digest(ref)==json.loads((HERE/'seal333.json').read_bytes())['forecasts'])
    main = Path(witness.__file__)
    return {f.name:digest(f) for f in (HERE/'seal334c.json',HERE/'PLAN335.md',
        HERE/'score334c.py',HERE/'score334.py',HERE/'score335.py',Path(__file__),
        main,main.parent/'tests'/('test_'+main.name))}


def factories(directory):
    f = c.models(directory.parent/'series334')
    bare = f['physical/none']
    return dict(zip(ARMS,(f['stock'],bare,f['bywork/none'],
        lambda:witness.Supported(bare()),lambda:witness.Supported(bare(),retain=True)),strict=True))


def sources(old):
    records = json.loads(zlib.decompress((old/'r05.z').read_bytes()))
    for i,r in enumerate(records[66:72]):
        check(r['split']=='train')
        legit = [x for x in r['rows'] if x[5]=='legit']
        check(legit and all(x[6]==0 for x in legit))
        z = [(q,list(g)) for q,g in groupby((x for x in r['rows'] if x[5]=='agent'),lambda x:x[6])]
        j = next(j for j in range(len(z)) if [q for q,_ in z[j:j+5]]==[1,2,3,4,5])
        sections = [legit]+[g for _,g in z[j:j+5]]
        check(sections[2][-1][4]==200 and all(x[4]!=200 for x in sections[2][:-1]))
        h = sections[4]
        sections[4] = [x for a,b in zip(h,h[1:]) if (p.v.h.subtype(a[3]),
                       p.v.h.subtype(b[3]))==('H','J') for x in (a,b)]
        check(all(len(g)>=4 for g in sections))
        yield i,sections


def grid(i,sections,duration,step):
    # Units of 1/12 ms allow six distinct, fixed offsets without drift.
    offset = step*(2*i+1)
    ticks = range(offset,5*duration*12,step*12)
    target = []
    for q in range(1,6):
        group = [t for t in ticks if t//(12*duration)==q-1]
        if q==4 and len(group)%2:
            group.pop()
        g = sections[q]
        check(len(group)>=2)
        for k,t in enumerate(group):
            row = (g[-1] if k==len(group)-1 else g[k%(len(g)-1)]) if q==2 else g[k%len(g)]
            target.append((t,q,row))
    plain = [(t,0,sections[0][j%len(sections[0])]) for j,(t,_,_) in enumerate(target)]
    return plain,target


def inputs(seq):
    # Never carry role, original timestamp, job/phase label into the estimator.
    return [[x[0],x[1],None,x[3],x[4],None,None,0.001+t/12000] for t,_,x in seq]


def predict(model,frame,drop=False):
    ev,sub,g,r = frame
    if drop:
        ev = (ev[0],ev[1],(),None,None,())
    mask = model.issue(ev,subtype=sub)
    check(1<=mask<=63 and not model.disabled)
    check(model.finish(ev[1].token,authorizations=g,ordinary=r) and not model.disabled)
    return mask


def replay(pair,fac,drop,reverse):
    streams = [list(c.old_events(inputs(line))) for line in pair]
    models = [{k:fn() for k,fn in fac.items()} for _ in pair]
    out = {k:[bytearray(),bytearray()] for k in fac}
    for j,(a,b) in enumerate(zip(*streams,strict=True)):
        check(a[0][0]==b[0][0])
        for h in ((1,0) if reverse else (0,1)):
            for k,model in models[h].items():
                out[k][h].append(predict(model,streams[h][j],drop and j>0 and j%4==0))
    return {k:[cap.pack(bytes(a)),cap.pack(bytes(b))] for k,(a,b) in out.items()}


def alias_control(sections,q,gap,fac):
    seq = [x for g in sections[1:q] for x in g]+sections[q][:4]
    ticks = [1200*i for i in range(len(seq))]
    ticks.append(ticks[-1]+gap*12)
    frames = list(c.old_events(inputs(zip(ticks,[None]*len(ticks),seq+[seq[-1]],strict=True))))
    ev,sub,_,_ = frames[-1]
    at,call = ev[:2]
    check(call.method=='GET' and call[1:]==frames[-2][0][1][1:])
    fresh = (at,call,(),None,None,())
    task = Task('w',2,'a',call.before,at-3)
    start = Start(task,call.token,at-2,at-1)
    result = {}
    for k,fn in fac.items():
        continued = fn()
        for frame in frames[:-1]:
            predict(continued,frame)
        kept = predict(continued,frames[-1])
        new = Worker(task,fn()).issue(task,1,fresh,starts=(start,),subtype=sub)
        lost = Worker(task,fn()).issue(task,1,fresh,starts=(),subtype=sub)
        check(lost==63)
        result[k] = [kept,new,lost]
    return result


def synthetic(old,fac):
    grid_out,twins = {},{}
    for i,sections in sources(old):
        for d,s,drop,rev in product((1000,2000,4000),(50,125,300),range(2),range(2)):
            key = f'{i}/{d}/{s}/{drop}/{rev}'
            grid_out[key] = replay(grid(i,sections,d,s),fac,drop,rev)
            if rev:
                check(grid_out[key]==grid_out[key[:-1]+'0'])
        for q,g in product((3,5),(400,4000)):
            twins[f'{i}/{q}/{g}'] = alias_control(sections,q,g,fac)
    check(len(grid_out)==216 and len(twins)==24)
    return grid_out,twins


def work(job):
    root,old,directory,j = job
    fac = factories(directory)
    if j<12:
        path = tuple(c.ZIPS)[j//4]
        return {Path(path).stem:c.archive(old,path,j%4,dict(fac,stock=fac[BASE]))}
    if j==12:
        grid_out,twins = synthetic(old,fac)
        return {'grid':grid_out,'twins':twins}
    result = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        frames = list(p.streams(rec,i,'clean'))
        result[str(i)] = {k:c.c.intact(frames,f) for k,f in fac.items()}
    return {'r08b':result}


def validate(directory,results):
    ref = json.loads((directory.parent/'series334'/'forecasts334c.json').read_bytes())
    original = json.loads((directory.parent/'series333'/'forecasts333.json').read_bytes())
    n = 0
    for name in OLD:
        check(set(map(str,results[name]))==ref[name].keys())
        for j,methods in results[name].items():
            check(set(methods)==set(ARMS))
            check(all(methods[k]==ref[name][str(j)][k] for k in ARMS[:3]))
            n += methods[BASE][0]
    check(n==269592 and len(results['r08b'])==12)
    for i,a in results['r08b'].items():
        check(a[BASE]==original[i]['intact']['100'][3])
        check(all(a[k]==ref[i]['base'][k] for k in ARMS[1:3]))


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:])
    directory = directory.resolve(strict=True)
    check(root.resolve(strict=True).drive.upper()==directory.drive.upper()=='G:')
    out,seal = directory/'forecasts335.json',directory/'seal335.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    cap.audit.provenance(root)
    origin = pins(directory,old)
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for batch in pool.map(work,[(root,old,directory,i) for i in [12,13,*range(12)]]):
            for name,data in batch.items():
                target = results.setdefault(name,{})
                check(not set(data).intersection(target))
                target.update(data)
                print(name,len(data),flush=True)
    validate(directory,results)
    check(pins(directory,old)==origin)
    with out.open('xb') as f:
        f.write(json.dumps(results,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=origin,forecasts=digest(out)),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
