"""Evaluate the sealed diagnostics. No current result or reference enters capture."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture277b as live
import score267b as scoring
from capture277b import HERE, a, ARMS, check, verify_or_write

DEST = HERE/'score277b.json'
LOCK = '1d171c7e41211360bd69020ad9f1f475cafa496746068a562cd3ae9e8316ff3a'


def ordinary(rows):
    check(len(rows)==675)
    counts = {}
    for key,values in zip(ARMS,zip(*rows,strict=True),strict=True):
        counts[key] = dict(n=len(rows),correct=values.count(1),
                           ambiguous=sum(v.bit_count()>1 for v in values),
                           excluded=sum(not v&1 for v in values),
                           changed=sum(r.baseline!=v for r,v in zip(rows,values,strict=True)))
    return counts


def classify(row):
    # A change in the decision under arbitrary continuation of a censored interval.
    out = {'depends_on_end':row.optimistic!=row.conservative,
           'depends_on_removal':row.complete_only!=row.conservative,
           'differs_conditional':row.conditional!=row.conservative}
    out.update((key,value!=row.baseline) for key,value in zip(ARMS,row,strict=True))
    return out


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(ARMS))
    check(saved['independent_start'] is False and saved['corporate'] is saved['delivery'] is None)
    reference,original = live.controls()
    def read(group,key):
        return live.unpack(saved[group].pop(key),reference[group].pop(key),original[group].pop(key))
    normal = {k:ordinary(read('normal',k)) for k in tuple(saved['normal'])}
    check(len(normal)==20)
    domains = ('all','first','pairs','q03',*(f'q{p}' for p in range(6)))
    counterfactual = defaultdict(Counter)
    changes,passed = defaultdict(Counter),defaultdict(Counter)
    counts = defaultdict(lambda:defaultdict(Counter))
    summary = defaultdict(Counter)
    positions = defaultdict(set)
    changed_truth = defaultdict(Counter)
    scoring.order.provenance(root)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs,tags = scoring.reference(rec),scoring.order.ordering(rec)
        pairs,first = scoring.groups(refs)
        labels = scoring.phases(refs,tags,'primary')
        cache = {}
        for mode in live.base.MODES:
            rows = read('records',f'{i}/{mode}')
            base = tuple(r.baseline for r in rows)
            check(len(rows)==len(refs))
            for j,row in enumerate(rows):
                if row.baseline==row.sliding:
                    continue
                for flag,present in classify(row).items():
                    if present:
                        positions[flag].add((i,j))
                        changes[mode][flag]+=1
                        changed_truth[flag][f'q{labels[j]}']+=1
                if mode=='clean':
                    for arm,mask in zip(ARMS,row,strict=True):
                        counterfactual[arm].update(n=1,excluded=int(not mask&1),
                                                   correct=int(mask==1))
            for arm,values in zip(ARMS,zip(*rows,strict=True),strict=True):
                key = base,values
                if key not in cache:
                    cache[key] = scoring.summarize(refs,labels,tags,values,base,pairs,first)
                cells,ok = cache[key]
                if ok is not None:
                    passed[mode][arm]+=int(ok)
                    if arm=='baseline':
                        passed[mode]['full']+=1
                for tag in domains:
                    counts[mode][tag+'/'+arm].update(cells[tag])
    check(i==11 and len(counts)==49)
    check(all(not s[k] for s in (saved,reference,original) for k in ('normal','records')))
    old = json.loads((HERE/'score271a.json').read_bytes())
    check(old['seal']==live.PREVIOUS)
    for mode,c in counts.items():
        check(passed[mode]['full']==4)
        for arm in ARMS:
            overall = c['all/'+arm]
            q03 = c['q03/'+arm]
            check(overall['n']==6088 and c['first/'+arm]['n']==93)
            check(q03['n']==3 and c['pairs/'+arm]['n']==524)
            check(overall['changed']==changes[mode][arm])
            summary[arm].update(overall)
            summary[arm].update(passed=passed[mode][arm],
                                full_modes=int(passed[mode][arm]==4),
                                paired_q03=q03['correct'],all_q03=q03['n'])
        for tag in domains:
            for arm,former in (('baseline','baseline'),('sliding','sliding'),
                               ('conditional','risk'),('retained','baseline')):
                check(c[tag+'/'+arm]==old['counts'][mode][tag+'/'+former])
    distinct = {k:len(positions[k]) for k in (*ARMS,'depends_on_end',
                                              'depends_on_removal','differs_conditional')}
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),reference=a.c.digest(Path(scoring.__file__)),
                modes=counts,passed=passed,summary=summary,ordinary=normal,
                changed=changes,distinct_positions=distinct,changed_truth=changed_truth,
                hypothetical_same_inputs_routine=counterfactual,independent_start=False,
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
