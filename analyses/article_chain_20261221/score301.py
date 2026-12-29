"""Only after a fixed capture. Compute per-record phase counts, pairs and empirical limits."""
from collections import Counter, defaultdict
from fractions import Fraction
import sys
import json
from pathlib import Path
import capture301 as c
from capture301 import ARMS,cap,check,HERE
from bound299c import power
from score299 import metadata

PIN = "112bc909066041d915bc692170301ed1bed3a5d0bde6ed18f04e3907d012bb0e"
DEST = HERE/'scores301.json'


def count(cell, row, truth, positive=True):
    bit = 1<<truth
    for name,value in zip(ARMS,row[:-1],strict=True):
        t = cell.setdefault(name,Counter())
        t.update(n=1,correct=value==bit,excluded=not value&bit,
                 positive_correct=positive and value==bit,changed=value!=row[0],
                 gained=value==bit and row[0]!=bit,lost=value!=bit and row[0]==bit,
                 new_exclusions=not value&bit and bool(row[0]&bit))


def controls(data):
    groups = defaultdict(dict)
    controls = defaultdict(list)
    for name,meta,rows,end in data:
        for i,row in enumerate(rows):
            count(groups[name],row,0)
            if name=='opened':
                count(groups['opened/'+meta[i]],row,0)
        if end:
            last = rows[-1]
            pattern,mask = end
            tags = [name]
            if name=='paired':
                tags.append(name+'/'+meta[0])
            for tag in tags:
                controls[tag].append((pattern,mask,last[-1]))
                count(groups[tag+'/last'],last,0)
    return groups,controls


def bounds(null, alt):
    out = {}
    for kind,flags in (('base',0),('route',4),('retry',2),('both',6),('full',15)):
        def dist(rows):
            return Counter((k,v,f&flags) for k,v,f in rows)
        x,y = dist(null),dist(alt)
        out[kind] = dict(power=str(power(x,y)),shared=sum(y[k] for k in x),
                         shared0=sum(x[k] for k in y))
    return out


def evaluate(root):
    check(cap.a.c.digest(c.DEST)==PIN)
    doc = json.loads(c.DEST.read_bytes())
    check(doc['pins']==c.pins())
    groups,null = controls(doc['control'])
    earlier = json.loads(c.c.DEST.read_bytes())
    archive,limits,pairs = {},{},{}
    total,phase,by_flags = defaultdict(dict),defaultdict(dict),defaultdict(Counter)
    passes = defaultdict(Counter)
    for i,(refs,edges,first,truth) in enumerate(metadata(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = c.unpack(doc['archive'].pop(key))
            for view,labels in truth.items():
                six = [{} for _ in range(6)]
                for r,y,ref in zip(rows,labels,refs,strict=True):
                    count(six[y],r,y,ref[0]<ref[1])
                    if mode=='clean' and view=='primary':
                        by_flags[str(r[-1])][str(y)] += 1
                tag = key+'/'+view
                for j,cell in enumerate(six):
                    for name,t in cell.items():
                        for bucket in (total[view],phase[view+'/'+str(j)],total[view+'/'+mode]):
                            bucket.setdefault(name,Counter()).update(t)
                if all(six):
                    archive[tag] = [[(cell[name]['n'],cell[name]['correct'],cell[name]['excluded'],
                                      cell[name]['positive_correct']) for cell in six] for name in ARMS]
                    for name in ARMS:
                        passes[view+'/'+mode][name]+=cap.prior.passes([cell[name] for cell in six])
            t = pairs.setdefault(mode,{name:Counter() for name in ARMS})
            for q,x,y,_ in edges:
                for k,name in enumerate(ARMS):
                    good = rows[x][k]==1 and rows[y][k]==(1<<q)
                    pos = all(refs[j][0]<refs[j][1] for j in (x,y))
                    t[name].update(n=1,both=good,positive=good and pos,
                        q3=q==3,both3=good and q==3,positive3=good and pos and q==3)
            if len(set(truth["primary"]))==6:
                old = c.c.unpack(earlier['archive'][key],earlier['book'])
                alt = [(ks[-1],original[0],r[-1]) for y,r,(original,_,ks) in
                        zip(truth["primary"],rows,old,strict=True) if y==3]
                limits[key] = {k:bounds(v,alt) for k,v in null.items()}
    check(not doc['archive'] and len(archive)==392 and len(limits)==196)
    successes = {view:{name:sum(passes[view+'/'+mode][name]==4 for mode in cap.MODES)
                       for name in ARMS} for view in truth}
    return dict(control=groups,archive=archive,limits=limits,successes=successes,
                pairs=pairs,total=total,phase=phase,passes=passes,flags=by_flags,
                capture=PIN,program=cap.a.c.digest(Path(__file__)),arms=ARMS)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = evaluate(Path(sys.argv[1]))
    print(cap.verify_or_write(DEST,doc,len(sys.argv)==3))
    print(doc['successes'])
    print({k:(v['correct'],v['excluded']) for k,v in doc['control']['opened'].items()})
