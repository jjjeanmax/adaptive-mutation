"""Evaluate consistency across groups. No times transferred from other versions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture184c as cap
from capture184c import c, prior, timed, HERE, check, digest, save, NAMES

SEAL = 'c9fb614465a9d7a482d2f94325886ca42e9980fd4f63a0cac2605724bbbaee98'


def evaluate(folder,root):
    check(digest(HERE/'sealed184c.json')==SEAL)
    doc = c.read('sealed184c')
    check(doc['base']==cap.SEAL and doc['pins']==cap.pins() and tuple(doc['names'])==NAMES and
          doc['parents']==[prior.PIN,timed.TIME])
    prior.chronology.provenance(root)
    scores,pairs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(2))
    changes, gaps = defaultdict(Counter), Counter()
    for part in ('r08b','test','r06'):
        data = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(data):
            if part=='r08b':
                refs = prior.reference(rec)
                labels = [r[3] for r in refs]
                matched = list(prior.matching(refs,False))
            else:
                _,labels,no = c.model.b.conditional(rec)
                gaps[part] += no
            for mode in c.MODES:
                key = f'{part}/{mode}'
                cols = c.recover(doc['entries'].pop(f'{key}/{i}'),len(NAMES))
                for name,values in zip(NAMES,cols,strict=True):
                    tag = key+'/'+name
                    check(all(x==y or (x==1 and y==63)
                              for x,y in zip(cols[0],values,strict=True)))
                    prior.tally(scores[tag],changes[tag],labels,cols[0],values)
                    if part=='r08b':
                        prior.paired(pairs[tag],matched,labels,values)
    check(not doc['entries'] and len(scores)==27)
    controls = {m:prior.external({k:[t[m] for t in items] for k,items in doc['controls'].items()},
                                NAMES) for m in c.MODES}
    counts = {k:prior.assess(v)['counts'] for k,v in scores.items()}
    verdicts = {}
    for name in NAMES[1:]:
        def retains(results,base):
            return all(not p or q for p,q in zip(base,results,strict=True))
        tests = Counter()
        for k,cell in scores.items():
            group = k.rsplit('/',1)[0]
            if not k.endswith('/'+name):
                continue
            raw = group+'/raw'
            old,new = scores[raw]['all'],cell['all']
            check(not new['introduced'] and not new['new_false_quiet'] and
                  new['right']+new['loss']==old['right'])
            tests['no_reduction_when_required'] += int(old['false_quiet']>0 and
                                                        new['false_quiet']>=old['false_quiet'])
            tests['lost_phase_gates'] += int(not retains(counts[k],counts[raw]))
            if k in pairs:
                tests['lost_pair_modes'] += int(pairs[k]['all']['right']<pairs[raw]['all']['right'])
        tests['lost_external_gates'] = sum(t['raw']['passed'] and not t[name]['passed']
                                           for v in controls.values() for t in v.values())
        tests['lost_external_quiet'] = sum(t['raw']['quiet']-t[name]['quiet']
                                            for v in controls.values() for t in v.values())
        verdicts[name] = dict(tests=tests, eligible_for_timing=not any(tests.values()))
    return dict(seal=SEAL,by_phase=scores,counts=counts,changes=changes,unbound=gaps,
                pairs=pairs,controls=controls,verdicts=verdicts,
                measured_times=None,corporate_validation=None)


if __name__=='__main__':
    save('score184c',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
