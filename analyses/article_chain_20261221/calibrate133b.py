"""Proposals assessed at both endpoints, with paired runs left out together."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import sys
import measure133b as b
from measure133b import z,sha,HERE,require,RestoreGate
import score132 as s

SEAL='c463a408451024aa06396cb034cadeaf9136ddfe67383b12d8d6f76b9cf79e66'
MODES=('single','bursts')
VALIDATION=dict(single='b3f4e2c0d9bcafccbf06b9c8cb6f3d8d870b2e20defa0116e14fd2d3daf4e621',
                bursts='f1d5b0fc54bac5f87092ae48c57f408f24ef92aee0317b266626adab965dbf33')
RULES=('strict','support','gated')


def allowed(hits,total):
    return total>0 and 0<=hits<=total and 20*(total-hits)<=total


def report(rows):
    n=sum(row['n'] for row in rows)
    hit=sum(row['both'] for row in rows)
    left=[[hit-row['both'],n-row['n']] for row in rows]
    enough=n>=20 and len(rows)>=6
    stable=all(allowed(*pair) for pair in left)
    return dict(n=n,both=hit,families=len(rows),breakdown=rows,without=left,
                passes=enough and allowed(hit,n) and stable,rate_ok=allowed(hit,n))


def proposals(ref,entries,by_phase):
    ts,qs=ref
    for cut,ready,(strict,support,gated) in entries:
        if support==strict:
            continue
        require(strict==6 and support in range(6),'not a restoration')
        end=cut+10000000
        i,j=bisect_left(ts,cut)-1,bisect_right(ts,end)-1
        require(0<=i<=j<len(qs),'missing timestamp')
        first=qs[i]==support
        last=qs[j]==support
        by_phase[support].update(n=1,request=int(first),scheduled=int(last),
                                 both=int(first and last),delivered=int(ready<=end),
                                 admitted=int(gated==support))


def audit(folder,mode,stage,digest):
    stem=b.name(mode,stage)
    require(sha(HERE/(stem+'.json'))==digest,'tape changed')
    doc=z.read(stem)
    require(b.pins(mode,stage)==doc['meta'],'metadata')
    gate=RestoreGate(frozenset(doc['meta']['eligible']))
    series=[b.restore(t,d,gate) for t,d in zip(doc['runs'],b.inputs(folder,mode,stage),strict=True)]
    require(len(series)==36,'run count')
    by_family=defaultdict(lambda:defaultdict(Counter))
    counts=defaultdict(s.counts)
    transitions=defaultdict(lambda:defaultdict(Counter))
    grid=tuple(t*b.a.STEP+25000000 for t in range(4,480))
    delays=[]
    for r,stream in zip(b.fit.f.partition(folder,stage),series,strict=True):
        entries=s.queue(b.SHIFT,480,*stream,0)
        delays.extend(at-cut for cut,at,_ in entries)
        ref=z.stats.reference(r)
        proposals(ref,entries,by_family[r['family']])
        for j,k in enumerate(RULES):
            calls=[(cut,at,row[j]) for cut,at,row in entries]
            s.account(ref,calls,grid,24000000000,counts[k],transitions[k])
    require(len(by_family)==18,'family count')
    phases=[]
    for q in range(6):
        rows=[dict(family=i,**v[q]) for i,(_,v) in enumerate(sorted(by_family.items())) if q in v]
        phases.append(report(rows))
    results={k:s.describe(v) for k,v in counts.items()}
    for v in results.values():
        require(v['application']['total'].total()==len(delays)==17136,'denominator')
    if not gate.eligible:
        require(results['strict']==results['gated'],'control changed')
    return dict(tape=digest,phases=phases,scores=results,transitions=transitions,
                late=sum(t>10000000 for t in delays),p95_ns=sorted(delays)[(95*len(delays)-1)//100])


def select(sets):
    require(set(sets)==set(MODES) and all(len(v['phases'])==6 for v in sets.values()),'missing mode')
    return [q for q in range(6) if all(v['phases'][q]['passes'] for v in sets.values())]


def main(folder,stage,flags):
    require(stage in ('validation','test'),'split')
    validation=stage=='validation'
    pins=VALIDATION if validation else z.read('testpins133b')
    sets={mode:audit(folder,mode,stage,pins[mode]) for mode in MODES}
    eligible=select(sets) if validation else z.read('selection133b')['eligible']
    out=dict(eligible=eligible,part=stage,modes=sets)
    if not validation:
        out['supported']=bool(eligible) and all(v['phases'][q]['rate_ok'] for v in sets.values()
                                                for q in eligible)
    stem='selection133b' if validation else 'test133b_result'
    z.stats.write(stem,out,flags)
    print(eligible,sha(HERE/(stem+'.json')))
    for mode,c in sets.items():
        print(mode,[(q['both'],q['n'],q['families'],q['passes']) for q in c['phases']],c['late'])
        for k,r in c['scores'].items():
            print(k,r['all_passed'],r['application']['total'])


if __name__=='__main__':
    main(Path(sys.argv[1]),sys.argv[2],sys.argv[3:])
