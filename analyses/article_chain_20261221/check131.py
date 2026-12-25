"""Post-score diagnostics only. No estimator reads this file or these fields."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json
import sys

from score131 import (PARTS, METHODS, archive, check, combine, confusion, groups,
                      guard, selections)


def paired_ceiling(blocks):
    """Extrema for forced decisions and a separate, selective 5% error budget."""
    n = sum(map(len, blocks))
    result = Counter(pairs=n)
    counts = []
    for block in blocks:
        keys = sorted({key for pair in block for key in pair})
        check(len(keys) <= 12, 'enumeration size')
        best_pairs = best_steps = 0
        for bits in product((False, True), repeat=len(keys)):
            assign = dict(zip(keys, bits))
            best_pairs = max(best_pairs, sum(assign[p] and not assign[m] for p,m in block))
            best_steps = max(best_steps, sum(assign[p]+(not assign[m]) for p,m in block))
        result['max_complete_pairs'] += best_pairs
        result['max_steps'] += best_steps
        pos,neg = (Counter(pair[i] for pair in block) for i in (0,1))
        counts.extend((pos[k],neg[k]) for k in keys)
    # An ambiguous reply contributes no correct answer or exclusion. For each
    # (FN, FP, TP), only the largest feasible TN matters for later groups.
    cap = n//20
    states = {(0,0,0): 0}
    for p,m in counts:
        out = dict(states)
        for (fn,fp,tp),tn in states.items():
            if fn+p <= cap:
                key = fn+p,fp,tp
                out[key] = max(out.get(key,0),tn+m)
            if fp+m <= cap:
                key = fn,fp+m,tp+p
                out[key] = max(out.get(key,0),tn)
        states = out
    result['max_weaker_side_with_uncertainty'] = max(
        min(tp,tn) for (_,_,tp),tn in states.items())
    result['max_errors_per_side'] = cap
    return dict(result)


def matched(traces,pool):
    data = defaultdict(list)
    totals = Counter()
    for block in groups(traces,pool,include_plan=False):
        pairs = list(selections([block]))
        if not pairs:
            continue
        for pos,neg in pairs:
            totals['same_set'] += int(set(pool[pos[1]]) == set(pool[neg[1]]))
            totals['same_outside'] += int(pos[3][0]==neg[3][0])
        for name,f in (('prefix',lambda x: 0), ('outside',lambda x: x[3][0]),
                       ('full',lambda x: pool[x[1]])):
            data[name].append([(f(p),f(m)) for p,m in pairs])
    return dict(equal=totals,**{k:paired_ceiling(v) for k,v in data.items()})


def overlap(folder,sample):
    worlds = {k:[json.dumps(row['world'],sort_keys=True,separators=(',',':'))
                 for row in archive(folder,k)] for k in PARTS}
    items = worlds['test']
    result = dict(test_distinct=len(set(items)))
    seen = set()
    for name in ('train','val'):
        seen.update(worlds[name])
        row = Counter(distinct=len(set(items)-seen))
        for world,trace in zip(items,sample['test'],strict=True):
            if world in seen:
                continue
            row['trajectories'] += 1
            for pred,label in zip(trace[2],trace[3],strict=True):
                row['steps'] += 1
                confusion(row,label=='hijacked',pred[0])
        result['unseen_through_'+name] = row
    return result


def continuous(traces):
    row = Counter()
    for _,_,answers,labels in traces:
        for i in range(1,len(labels)):
            if labels[i-1]=='hijacked' and labels[i]!='hijacked':
                row['returns'] += 1
                for j,name in enumerate(METHODS):
                    row[name] += int(answers[i-1][j] and answers[i][j])
                break
    return row


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'directory [--write]')
    folder = Path(sys.argv[1])
    sample,pool = combine(folder)
    result = dict(matched=matched(sample['test'],pool),overlap=overlap(folder,sample),
                  continuous=continuous(sample['test']))
    guard('audit131.json',result,len(sys.argv)==3)
    print(json.dumps(result))
