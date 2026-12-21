"""Exact finite-sample upper bounds with a per-class exclusion constraint.

Assume zero latency and permit a different rule for every experimental block
and resource. This favors the classifier. At each distinct input, only three
outputs can be nondominated: either singleton or the set containing both.
Larger sets covering both tie the latter on these two metrics. Any other
nonsingleton is dominated by the set containing both.
"""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

import verify_blind
import verify_slots


HERE = Path(__file__).resolve().parent


def solve(rows, code, cue):
    groups = defaultdict(Counter)
    labels = ('q0', code)
    for row in rows:
        groups[row.version, cue(row)][row.target] += 1
    counts = [sum(v[p] for v in groups.values()) for p in labels]
    if counts != [32,32] or len(rows) != sum(counts) or len(groups) > 4:
        raise ValueError('unexpected label population')
    passed = eligible = best_min = best_sum = 0
    best_budget = len(rows)
    for pattern in product((None,*labels),repeat=len(groups)):
        correct = [0,0]
        errors = [0,0]
        for answer, freq in zip(pattern,groups.values()):
            if answer is not None:
                for i,phase in enumerate(labels):
                    (correct if answer==phase else errors)[i] += freq[phase]
        safe = all(20*e<=n for e,n in zip(errors,counts))
        useful = all(5*c>=4*n for c,n in zip(correct,counts))
        if safe:
            eligible += 1
            best_min = max(best_min,min(correct))
            best_sum = max(best_sum,sum(correct))
        if useful:
            best_budget = min(best_budget,max(errors))
        passed += int(safe and useful)
    return dict(n_per_label=32, labels=list(labels), distinct_inputs=len(groups),
                label_counts_by_input=[dict(version=k[0], cue=k[1], counts=[v[p] for p in labels])
                                       for k,v in sorted(groups.items())],
                rules=3**len(groups), rules_meeting_risk=eligible, rules_meeting_both=passed,
                best_worse_class_correct_under_risk=best_min, best_total_correct_under_risk=best_sum,
                least_worst_class_exclusions_at_required_accuracy=best_budget if best_budget<len(rows) else None)


def evaluate(module, cue):
    records = module.operations()
    return {block:{kind:solve([r for r in records if r.block==block and r.resource==kind],code,cue)
                   for kind,code in module.LABEL.items()} for block in module.BLOCKS}


def report():
    return dict(scope='optimistic offline feasibility on the fixed labels, not a phase forecast',
                min_correct=[4,5],max_excluded=[1,20],
                growth=evaluate(verify_blind,lambda r:r.wrote),
                destination=evaluate(verify_slots,lambda r:r.mismatch))


if __name__=='__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        if data!=json.loads((HERE/'feasibility.json').read_bytes()):
            raise ValueError('feasibility counts changed')
        print('Constrained phase feasibility reproduced')
    else:
        print(json.dumps(data,sort_keys=True,indent=2))
