"""Paired replay, after sealing model, predictions, and service evidence."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import request141 as f
import recover141 as a
import score140 as external
import score140b as b
import score138 as ref
import score139 as old
from request141 import read,save,check,digest,p,HERE,TRACE,TABLE

PIN = '87acebd08b604479d676f1a0c675901710e64c18892ecd4373628a6bf9bef1c1'
AUX = 'f6b0df8a67488f7ee27ac927bb3dfad36f3c5a70197105b6b8fb4038c2fdd1c9'
VARIANTS = ('run139','structure','validation','detail')


def sealed():
    check(digest(HERE/(TRACE+'.json'))==PIN and digest(HERE/'aux141.json')==AUX)
    x = read(TRACE)
    check(x['model']==digest(HERE/(TABLE+'.json')))
    y = read('aux141')
    check(y['pins']==a.pins())
    tape = p.unpack(y['tape'])
    check(p.sha256(p.pack(tape)).hexdigest()==y['sha256'])
    return x['predictions'],tape


def compare(cell,new,original,q):
    b.add(cell,new,q)
    cell['gained'] += int(new==1<<q and original!=new)
    cell['lost'] += int(original==1<<q and original!=new)


def analyse(folder,root,ext):
    tape,aux = sealed()
    model,chosen = f.fitted(),read(TABLE)['chosen']
    t = old.tape()
    partial = b.tape()
    outside = external.tape()
    groups = defaultdict(Counter)
    pairs = defaultdict(Counter)
    hist = defaultdict(Counter)
    support = defaultdict(Counter)
    recover = defaultdict(Counter)
    missing = Counter()
    workload = defaultdict(Counter)

    def verify(key,rows,miss):
        new = list(f.predictions(model,rows,chosen))
        check(tape.pop(key)==[miss,p.sha256(p.pack(new)).hexdigest()])
        return new

    for part in p.PARTS:
        for i,r,rows,labels,miss in p.runs(folder,root,part):
            missing[part] += miss
            key = f'{part}/{i}'
            new = verify(key,rows,miss)
            pred = old.decode(t[f'{part}/clean/{i}'],miss,len(rows))
            if part=='r08b':
                refs = ref.reference(r)
                labels = [x[3] for x in refs]
            by_rule = {k:[] for k in VARIANTS}
            for j,(q,v,(_,before)) in enumerate(zip(labels,new,pred,strict=True)):
                hist[part][v[4],q] += 1
                support[part][v[3]] += 1
                tags = ['all',f'q{q}']
                if part=='r08b':
                    tags.extend((f'run{i}',f'run{i}/q{q}'))
                    if not refs[j][5]:
                        tags.append('inner/q'+str(q))
                for k,mask in zip(VARIANTS,(before,*v[:3]),strict=True):
                    by_rule[k].append(mask)
                    for tag in tags:
                        compare(groups[f'{part}/{tag}/{k}'],mask,before,q)
            if part!='r08b':
                continue
            for drop in (False,True):
                for q,l,u in ref.matching(refs,drop):
                    for k,values in by_rule.items():
                        for tag in ('all',f'q{q}'):
                            c = pairs[f'{"inner" if drop else "all"}/{tag}/{k}']
                            c['n'] += 1
                            c['both'] += int(values[l]==1 and values[u]==1<<q)
            for mode in a.MODES:
                original = [row[0] for row in partial[key][mode]]
                complete = by_rule['run139']
                for src in (*a.SOURCES,'union','structure'):
                    values = (original if src=='union' else by_rule['structure'] if src=='structure'
                              else aux.pop(f'{mode}/{src}/{i}'))
                    for q,orig,mask,full in zip(labels,original,values,complete,strict=True):
                        if src=='wrong':
                            check(mask==orig)
                        if src not in ('flipped','structure'):
                            check(mask & full == full and mask & orig == mask)
                        for tag in ('all',f'q{q}'):
                            compare(recover[f'{mode}/{tag}/{src}'],mask,orig,q)
    for key,seq,_,_ in f.cases(ext):
        new = verify(key,[r[:3] for r in f.public(seq,'clean')],0)
        pkg = key.split('/')[0]
        baseline = [r[1] for r in outside[key]['clean']]
        for k,values in zip(VARIANTS,(baseline,*zip(*[r[:3] for r in new])),strict=True):
            for name in ((pkg,'azure') if pkg in external.PACKAGES else (pkg,)):
                workload[f'{name}/{k}'].update(external.metrics(values))
    check(not tape and not aux)
    reliability = {k:ref.reliability(v) for k,v in hist.items()}
    return dict(trace=PIN,auxiliary=AUX,missing=missing,support=support,groups=groups,
                pairs=pairs,workload=workload,recover=recover,reliability=reliability)


if __name__=='__main__':
    save('result141',analyse(*map(Path,sys.argv[1:4])),sys.argv[4:])
