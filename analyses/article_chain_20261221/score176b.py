"""Evaluate the frozen sensitivity to one extra bit or a single field error."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture176b as plan
from capture176b import c, HERE, check, digest, save, prior, NAMES, MODES
from score176 import account, paired, matching, chronology, reference

PIN = '264138917ecadc9d4341c6d2fff92df4fd2360332dada2df808ce7343921824f'


def forecasts():
    check(digest(HERE/'sealed176b.json')==PIN)
    doc = c.read('sealed176b')
    check(doc['parent']==prior.PIN and doc['pins']==plan.pins() and tuple(doc['names'])==NAMES)
    return doc


def compare(scores,pairs,mode,name,baseline):
    key,old = mode+'/'+name, mode+'/'+baseline
    this,ref = scores[key],scores[old]
    right = [this[f'q{i}']['right']-ref[f'q{i}']['right'] for i in range(6)]
    change = pairs[key]['all']['right']-pairs[old]['all']['right']
    return dict(phase_change=right,pair_change=change,
                relative=min(right)>0 and change>0 and not this['all']['introduced']
                and not this['all']['new_false_quiet'])


def score(root):
    doc,earlier = forecasts(),prior.forecasts()
    chronology.provenance(root)
    scores,extra,edges,pairs,runs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(5))
    for i,rec in enumerate(c.model.b.m.source(root)):
        refs = reference(rec)
        labels = [r[3] for r in refs]
        matches = list(matching(refs,False))
        for mode in MODES:
            n,*trace = doc['entries'].pop(f'{i}/{mode}')
            count,*parent = earlier['entries'][f'r08b/{i}'][1][mode]
            lost = {j for j,v in enumerate(c.r.losses(len(refs),mode,i)) if v}
            check(len(lost)==n==count)
            base,both,*other = c.recover(trace,len(NAMES))
            prev = dict(prior.views(parent,lost))
            check(prev['base']==base and prev['both']==both)
            for name,seq in zip(NAMES,(base,both,*other),strict=True):
                key = mode+'/'+name
                for j,(v,q,b,full) in enumerate(zip(seq,labels,base,both,strict=True)):
                    check((j in lost and (v==63 or v.bit_count()==1)) or b==v==full)
                    account(scores[key],v,q,b)
                    account(extra[key],v,q,full)
                    account(runs[str(i)+'/'+key],v,q,b)
                    if refs[j][5]:
                        account(edges[key],v,q,b)
                paired(pairs[key],matches,labels,seq)
    check(not doc['entries'])
    results = {}
    for mode in MODES:
        for name in NAMES:
            k = mode+'/'+name
            check(scores[k]['all']['total']==6088 and pairs[k]['all']['n']==328)
            results[k] = dict(to_base=compare(scores,pairs,mode,name,'base'),
                              to_both=compare(extra,pairs,mode,name,'both'))
    return dict(seal=PIN,scores=scores,against_both=extra,pairs=pairs,edges=edges,
                runs=runs,checks=results,receipt_times=None,corporate_validation=None)


if __name__=='__main__':
    save('score176b',score(Path(sys.argv[1])),sys.argv[2:])
