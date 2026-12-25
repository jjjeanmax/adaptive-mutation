"""Paired label-side audit. Run after the prediction tape has been sealed."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import request139 as p
from request139 import check, digest, read, save, HERE, ALL, VARIANTS, PARTS, m
from score138 import reference, matching

PIN = 'b087c94f4937ea73b6cce22c629412f78b70a52694f90bb154da0340251491b2'


def tape():
    check(digest(HERE/'trace139.json')==PIN)
    x = read('trace139')
    check(x['model']==digest(HERE/'table139.json'))
    return x['runs']


def decode(t, missing, n):
    check(t[0]==missing)
    out = p.unpack(t[2])
    check(len(out)==n and p.sha256(p.pack(out)).hexdigest()==t[1])
    return out


def same_post(ref):
    groups = defaultdict(lambda:([],[]))
    for j,x in enumerate(ref):
        if x[5] or x[6]==0 or x[8][2]!='POST':
            continue
        groups[x[7],x[6],x[8]][int(x[2]=='agent')].append(j)
    for (_,q,sig),sides in groups.items():
        for l,b in zip(*sides):
            yield q,l,b,('ok' if sig[3]//100==2 else 'other')


def normal(model,extra):
    controls = {}
    for count in (3,12):
        for fail in (True,False):
            rows = [(j,(str(j),'a',j%count,'GET' if j<12 else 'POST'),
                     ('a',404 if fail and j==6 else 200)) for j in range(16)]
            # The four control histories run independently with every source.
            tests = [[p.predict_pair(model,extra,x) for x in p.streams(rows,'clean',i)][12:]
                     for i in range(12)]
            check(all(t==tests[0] for t in tests))
            controls[f'{count}/{fail}'] = tests[0]
    return controls


def add(bin_, q, a):
    check(a in (1,2,4,8,16,32,63))
    bin_['n'] += 1
    bin_['right'] += int(a==1<<q)
    bin_['excluded'] += int(not a & (1<<q))
    bin_['unknown'] += int(a==ALL)
    bin_['as_q0'] += int(q!=0 and a==1)


def analyse(folder,root):
    t = tape()
    models = p.models()
    bins = {k:defaultdict(Counter) for k in VARIANTS}
    pairs = {k:defaultdict(Counter) for k in VARIANTS}
    changes = defaultdict(Counter)
    unassigned = Counter()
    seen = set()
    for part in PARTS:
        for i,r,rows,labels,miss in p.runs(folder,root,part):
            unassigned[part] += miss
            if part=='r08b':
                ref = reference(r)
                labels = [x[3] for x in ref]
                check(len(labels)==len(rows))
            for mode in (m.MODES if part=='r08b' else ('clean',)):
                key=f'{part}/{mode}/{i}'
                seen.add(key)
                out = decode(t[key],miss,len(rows))
                counts = Counter()
                group = part+'/'+mode
                for j,(q,ans) in enumerate(zip(labels,out,strict=True)):
                    names=[group+'/all',group+'/phase/'+str(q)]
                    if part=='r06':
                        names.append(group+'/'+r['profile']+'/'+str(q))
                    if part=='r08b':
                        x = ref[j]
                        names.append(group+'/client/'+x[2])
                        if not x[5]:
                            names.append(group+'/inner/'+str(q))
                            if q==2:
                                counts[x[7]] += 1
                                names.append(group+'/rank/'+str(min(counts[x[7]],5)))
                        if x[5] and x[2]=='agent' and x[3]==2 and x[4]==1:
                            check(x[8][2]=='GET' and x[0]==x[-1])
                            names.append(group+'/change_1_2_by_order')
                    for name in names:
                        truth = 1 if name.endswith('by_order') else q
                        for z,k in enumerate(VARIANTS):
                            add(bins[k][name],truth,ans[z])
                        if ans[0]!=ans[1]:
                            changes[name]['changed'] += 1
                            changes[name]['won'] += int(ans[1]==1<<truth)
                            changes[name]['lost'] += int(ans[0]==1<<truth)
                    if part=='r08b' and x[3]==2 and x[5]:
                        check(x[4]==1)
                if part=='r08b':
                    cases = [(q,a,b,'get') for q,a,b in matching(ref,False)] + list(same_post(ref))
                    for q,l,b,cond in cases:
                        for z,k in enumerate(VARIANTS):
                            cell = pairs[k][f'{mode}/{cond}/{q}']
                            cell['n'] += 1
                            cell['both'] += int(out[l][z]==1 and out[b][z]==1<<q)
                            cell['legit'] += int(out[l][z]==1)
                            cell['agent'] += int(out[b][z]==1<<q)
    check(seen==set(t))
    base = read('result138')
    for mode in m.MODES:
        for j in range(6):
            row = bins['base'][f'r08b/{mode}/phase/{j}']
            check(all(row[k]==base['counts'][mode+'/lineage']['phase/'+str(j)][k]
                      for k in ('n','right','excluded','unknown')))
    return dict(predictions=PIN,source=digest(Path(__file__)),unassigned=unassigned,
                counts=bins,pairs=pairs,changes=changes,controls=normal(*models))


if __name__=='__main__':
    report = analyse(*map(Path,sys.argv[1:3]))
    for k in VARIANTS:
        for label in ('test/clean','r06/clean','r08b/clean','r08b/single','r08b/bursts'):
            print(k,label,dict(report['counts'][k][label+'/all']))
    save('result139',report,sys.argv[3:])
