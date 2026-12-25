"""Preserve checked views separately from release of any scores."""
from collections import defaultdict
from itertools import groupby
from pathlib import Path
from time import perf_counter_ns as clock
from hashlib import sha256
import sys
import capture159 as c
import request141 as w
from score159 import PIN
from capture159 import b, check, digest, read, HERE, LAB, ALL, PROFILE, save, pack
from capture153 import p
from phase_response_screen import Checked, Estimates, Query

TRACE='87acebd08b604479d676f1a0c675901710e64c18892ecd4373628a6bf9bef1c1'


def pins():
    paths=(Path(__file__),HERE/'PLAN159B.md',LAB/'phase_response_screen.py',HERE/'trace141.json',
           HERE/'score159.json',HERE/'capture159.py')
    return dict(c.pins(), **{f.name:digest(f) for f in paths})


def inputs():
    check(digest(HERE/'sealed159.json')==PIN and digest(HERE/'trace141.json')==TRACE)
    check(read('sealed159')['code']==c.pins())
    prior = read('trace141')
    check(digest(HERE/'table141.json')==prior['model'] and read('table141')['chosen']==610000)
    return c.inputs()[0],w.fitted()[0],prior['predictions']


def resource_rows(part,r,rows,missing,table,trace):
    raw = b.m.incoming(r) if part=='r08b' else w.p.assigned(r)[0]
    prior=list(w.predictions((table,530000),raw,610000))
    check(trace==[missing,sha256(pack(prior)).hexdigest()])
    codes={}
    out=[]
    for (tick,(key,sid,obj,method),(after,_)),(stamp,call,end) in zip(raw,rows,strict=True):
        check((tick,key,sid,method,after)==(stamp,call.request,call.before,call.method,end.after))
        out.append(Query(key,sid,codes.setdefault(obj,len(codes)),method))
    return out,prior


def predict(rows,queries,model,table,clocks=None):
    observer = Checked(model,(table,610000))
    out=[]
    for tick,batch in groupby(rows,lambda r:r[0]):
        g=tuple(batch)
        calls=tuple(queries[len(out):len(out)+len(g)])
        ends=tuple(e for t,q,e in g)
        if clocks is not None:
            start=clock()
        estimates=observer.begin(tick,calls,profile=PROFILE,complete=True,objects_complete=True)
        if clocks is not None:
            end=clock()
        ok=observer.finish(ends)
        if clocks is not None:
            finished=clock()
            clocks[0].append(end-start)
            clocks[1].append(finished-end)
        check(ok and observer.other.valid)
        out.extend(estimates)
    check(len(out)==len(queries))
    return out


def capture(folder,root,timed):
    model,table,legacy=inputs()
    hashes=read('sealed159')['hashes']
    details={}
    latencies=defaultdict(lambda:([],[]))
    for part,i,record,rows,n in c.batches(folder,root):
        q,base=resource_rows(part,record,rows,n,table,legacy[f'{part}/{i}'])
        for mode in c.MODES:
            key=f'{part}/{i}/{mode}'
            clocks = latencies[mode] if timed and part=='r08b' else None
            altered=list(b.inputs(rows,mode,i))
            actual=predict(altered,q,model,table,clocks)
            raw=c.replay(rows,model,altered)
            old=[(a.reset,*rest) for a,rest in zip(actual,raw,strict=True)]
            check([n,c.fingerprint(old)]==hashes.pop(key))
            for a,r,v in zip(actual,raw,base,strict=True):
                check(a.compatible==r[0] and a.structure==v[1])
                check(all(x&a.compatible==a.compatible for x in a[2:5]))
                check(a.no_objects==a.reset|a.compatible)
                check(all(a.screened & x==x for x in (a.relaxed,a.compatible)))
                check(a.no_objects & a.screened==a.screened)
            details[key]=[n,c.fingerprint(actual),p.coded(actual)]
        if (i+1)%36==0:
            print(part,i+1,flush=True)
    check(not hashes)
    if timed:
        summary={}
        for mode,arrays in latencies.items():
            for kind,values in zip(('begin','finish'),arrays,strict=True):
                values.sort()
                n=len(values)
                check(n==5120)
                summary[mode+'/'+kind]=[n,values[(n*95-1)//100],values[-1],sum(t>=250000000 for t in values)]
        save('local159b',summary,['--write'])
    return dict(program=pins(),input=PIN,views=Estimates._fields,entries=details)


if __name__=='__main__':
    save('sealed159b',capture(*map(Path,sys.argv[1:3]),timed='--write' in sys.argv),sys.argv[3:])
