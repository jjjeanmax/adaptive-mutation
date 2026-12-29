"""Evaluate the frozen line-wide correction against both previous sets of decisions."""
import json
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture311b as b
from capture311b import a, check, cap
import score311 as old

PIN = '0e06695bb914308c05b97a573bdd577a30926912c76bd46d984a28c54ab36762'
DEST = a.HERE/'scores311b.json'
ARMS = old.ARMS


def count(table,r,y,ref,original):
    old.count(table,r,y,ref[0]<ref[1])
    bit = 1<<y
    check(r[0]==original[0])
    for name,value,prior in zip(ARMS,r,original,strict=True):
        check(value==r[0] or value==prior)
        table[name].update(vs311_changed=value!=prior,
            vs311_added=not value&bit and bool(prior&bit),
            vs311_recovered=not prior&bit and bool(value&bit),
            vs311_gained=value==bit and prior!=bit,vs311_lost=value!=bit and prior==bit)


def evaluate(inputs,doc,prior):
    phases,totals,pairs = defaultdict(dict),defaultdict(dict),defaultdict(dict)
    controls,passes,archive = defaultdict(dict),defaultdict(Counter),{}
    for key,entry in doc['controls'].items():
        for r,v in zip(a.unpack(entry),a.unpack(prior['controls'][key]),strict=True):
            check(r[0]==v[0])
            old.count(controls[key],r,0)
    for i,(refs,edges,first,truth) in enumerate(inputs):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = a.unpack(doc['archive'].pop(key))
            original = a.unpack(prior['archive'][key])
            for view,labels in truth.items():
                six = [{} for _ in range(6)]
                for r,y,ref,v in zip(rows,labels,refs,original,strict=True):
                    count(six[y],r,y,ref,v)
                for j,cell in enumerate(six):
                    for name,t in cell.items():
                        buckets = [totals[view],phases[view+'/'+str(j)]]
                        if mode=='clean':
                            buckets.extend([totals[view+'/clean'],phases[view+'/clean/'+str(j)]])
                        for bucket in buckets:
                            bucket.setdefault(name,Counter()).update(t)
                if all(six):
                    archive[key+'/'+view] = [[(cell[name]['n'],cell[name]['correct'],
                        cell[name]['excluded'],cell[name]['positive_correct'],
                        cell[name]['new_exclusions']) for cell in six] for name in ARMS]
                    for name in ARMS:
                        passes[view+'/'+mode][name]+=cap.prior.passes([cell[name] for cell in six])
            for q,x,y,_ in edges:
                pos = all(refs[j][0]<refs[j][1] for j in (x,y))
                for k,name in enumerate(ARMS):
                    good = rows[x][k]==1 and rows[y][k]==(1<<q)
                    for tag in ('all',mode):
                        pairs[tag].setdefault(name,Counter()).update(n=1,both=good,
                            positive=good and pos,q3=q==3,both3=good and q==3,
                            positive3=good and pos and q==3,window3=pos and q==3)
    check(not doc['archive'] and len(archive)==392 and pairs['clean']['base']['n']==524)
    successes = {view:{name:sum(passes[view+'/'+mode][name]==4 for mode in cap.MODES)
                       for name in ARMS} for view in truth}
    return dict(control=controls,archive=archive,successes=successes,
                challenge=old.challenge(doc['challenge']),pairs=pairs,total=totals,phase=phases,
                passes=passes)


def run(root):
    check(cap.a.c.digest(b.DEST)==PIN)
    doc = json.loads(b.DEST.read_bytes())
    check(doc['pins']==b.pins() and tuple(doc['arms'])==ARMS)
    prior = json.loads(a.DEST.read_bytes())
    check(prior['pins']==a.pins())
    inputs = list(old.metadata(root))
    results = {s:evaluate(inputs,doc['results'][s],prior) for s in b.START}
    return dict(capture=PIN,program=cap.a.c.digest(Path(__file__)),arms=ARMS,
                counter=cap.a.c.digest(Path(old.__file__)),results=results)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = run(Path(sys.argv[1]))
    print(cap.verify_or_write(DEST,doc,len(sys.argv)==3))
    for k,t in doc['results'].items():
        print(k,t['successes'])
