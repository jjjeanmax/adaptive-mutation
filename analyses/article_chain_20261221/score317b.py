"""Re-score the sealed diagnostic under both archived reference conventions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score311b as old
import capture317b as capture
from capture317b import check, digest, cap, a, b, ARMS

PIN = '6b686e7f1ea2dd4379bdbc74068ec5e2f17caafd745bdf690d4584c8109611c9'
DEST = HERE/'scores317b.json'
FULL = (4,5,10,11)
FAILS = {'both_bursts/600':188, 'both_bursts/18000':172,
         'both_bursts/24000':163, 'both_bursts/25000':163}


def compare(entry, prior):
    rows = capture.unpack(entry)
    for (base, once, feedback), row in zip(rows,a.unpack(prior),strict=True):
        check(base == row[-1])
        check((once==base and feedback==base) or
              (base==25 and once in (25,8) and feedback==8))
    return rows


def tally(t,code,q,base,positive=None):
    target = 1 << q
    t['n'] += 1
    t['correct'] += int(code==target)
    t['excluded'] += int(not code & target)
    t['uncertain'] += int(code.bit_count()>1)
    if positive is not None:
        t['positive_window'] += int(positive)
        t['positive_correct'] += int(positive and code==target)
    if code != base:
        t['changed'] += 1
        t['gained'] += int(code==target)
        t['added'] += int(not code & target and bool(base & target))
        if positive is not None:
            t['gain_with_window'] += int(positive and code==target)


def controls(doc,previous,benchmark):
    groups = defaultdict(lambda:defaultdict(Counter))
    for k,entry in doc['controls'].items():
        rows = compare(entry, previous['controls'][k])
        for row in rows:
            for name,v in zip(ARMS,row,strict=True):
                tally(groups[k][name], v, 0, row[0])
        for field in ('n','correct','excluded'):
            check(groups[k]['base'][field]==benchmark['control'][k]['combined'][field])
    for (p,d,entry),prior in zip(doc['challenge'], previous['challenge'], strict=True):
        check([p,d]==prior[:2])
        for row in compare(entry,prior[2]):
            for name,v in zip(ARMS,row,strict=True):
                for q in (0,3):
                    tally(groups['challenge_'+str(q)][name],v,q,row[0])
    check(groups['challenge_3']['once']['n']==800)
    return groups


def evaluate(inputs,doc,previous,benchmark):
    table = defaultdict(lambda:defaultdict(Counter))
    pairs = defaultdict(lambda:defaultdict(Counter))
    unique = defaultdict(set)
    passed = defaultdict(lambda:defaultdict(Counter))
    residual = []
    spare = defaultdict(lambda:defaultdict(Counter))
    fails = defaultdict(lambda:defaultdict(dict))
    positions = defaultdict(Counter)
    for i,(refs,edges,first,truth) in enumerate(inputs):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = compare(doc['archive'].pop(key),previous['archive'].pop(key))
            for q,x,y,_ in edges:
                for idx,name in enumerate(ARMS):
                    good=rows[x][idx]==1 and rows[y][idx]==(1<<q)
                    pos=all(refs[j][0]<refs[j][1] for j in (x,y))
                    for bucket in (('all','clean') if mode=='clean' else ('all',)):
                        pairs[bucket][name].update(n=1,both=int(good),q3=int(q==3),
                            both3=int(good and q==3),positive3=int(q==3 and pos and good))
            for view,labels in truth.items():
                scores = {name:[Counter() for _ in range(6)] for name in ARMS}
                for j,(row,q,ref) in enumerate(zip(rows,labels,refs,strict=True)):
                    pos = ref[0]<ref[1]
                    for name,v in zip(ARMS,row,strict=True):
                        tally(scores[name][q],v,q,row[0],pos)
                        if j in first:
                            tally(table[view+'/first'][name],v,q,row[0],pos)
                            if i in FULL:
                                tally(table[view+'/first_full'][name],v,q,row[0],pos)
                        if v!=row[0]:
                            unique[view+'/'+name+'/'+str(q)].add((i,j))
                            if i==5:
                                positions[view+'/'+name][str(j)] += 1
                for name,six in scores.items():
                    for q,t in enumerate(six):
                        table[view][name].update(t)
                        table[view+'/'+str(q)][name].update(t)
                        if mode=='clean':
                            table[view+'/clean'][name].update(t)
                        if i in FULL:
                            table[view+'/full'][name].update(t)
                            table[view+'/full/'+str(i)+'/'+str(q)][name].update(t)
                            if name=='base':
                                original=benchmark['archive'][key+'/'+view][-1][q][:4]
                                fields=('n','correct','excluded','positive_correct')
                                check(original==[t[f] for f in fields])
                            if not cap.prior.passes([t]):
                                residual.append([view,i,mode,name,q,t['correct'],t['excluded'],t['n']])
                    if i in FULL:
                        passed[view][name][mode]+=cap.prior.passes(six)
                        if i==5:
                            n = six[3]['n']
                            room = six[3]['correct'] - ((4*n+4)//5)
                            spare[view][name][str(room)] += 1
                            if mode in FAILS:
                                fails[view][name][mode]=[room,rows[FAILS[mode]][ARMS.index(name)]]
    check(not doc['archive'] and not previous['archive'])
    for view in ('primary','ordered'):
        for field in ('n','correct','excluded','positive_window','positive_correct'):
            check(table[view]['base'][field]==benchmark['total'][view]['combined'][field])
        check(table[view+'/first_full']['base']['n']==2352)
    for field in ('n','both','q3','both3','positive3'):
        check(pairs['all']['base'][field]==benchmark['pairs']['all']['combined'][field])
    totals={v:{arm: [sum(z==4 for z in counts.values()),sum(counts.values())]
               for arm,counts in arms.items()} for v,arms in passed.items()}
    distinct = {k:len(v) for k,v in unique.items()}
    return dict(archive=table,pairs=pairs,passed=totals,failures=residual,
                distinct=distinct,spare=spare,fail_modes=fails,record5=positions,
                controls=controls(doc,previous,benchmark))


def run(root):
    check(digest(capture.DEST)==PIN and digest(old.DEST)=='7d3ac822215fe0f76f522fd032e006c2582815b541fcd61ef5db23e630487bac')
    doc=json.loads(capture.DEST.read_bytes())
    check(doc['pins']==capture.pins() and tuple(doc['arms'])==ARMS)
    baseline=capture.inputs()
    benchmark=json.loads(old.DEST.read_bytes())
    refs=list(old.old.metadata(root))
    result={s:evaluate(refs,doc['results'][s],baseline[s],benchmark['results'][s]) for s in b.START}
    return dict(capture=PIN,program=digest(Path(__file__)),reference=digest(Path(old.old.__file__)),
                results=result)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc=run(Path(sys.argv[1]))
    print(cap.verify_or_write(DEST,doc,len(sys.argv)==3))
    for k,v in doc['results'].items():
        print(k,v['passed'],v['spare']['primary'])
