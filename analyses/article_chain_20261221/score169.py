"""Evaluate the frozen mask sets. No action or decision-time claim."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture169 as plan
from capture168 import HERE, check, digest, read, save, MODES, recover, model
from score168 import (tally, quality, changes, timing, chronology, reference,
                      matching, compare)

PIN = 'b4954203e9d7b64067d149acd5a8db37e33d9b7482d63b7cd608fe4c9ab988ff'


def forecasts():
    check(digest(HERE/'sealed169.json') == PIN)
    doc = read('sealed169')
    check(doc['parent'] == plan.driver.PIN and doc['pins'] == plan.pins()
          and tuple(doc['variants']) == plan.VARIANTS
          and tuple(doc['names']) == plan.Estimate._fields
          and set(doc['entries']) == set(map(str, range(12))))
    return doc


def views(group, base):
    for name in plan.VARIANTS:
        n, *trace = group[name]
        rows = recover(trace, 5)
        check(rows[0] == base)
        if name == 'observed':
            observed = rows
        for method, values, nominal in zip(plan.Estimate._fields,rows,observed,strict=True):
            if name != 'observed' and method not in ('conditional','robust'):
                continue
            yield name+'/'+method, n, values, nominal


def account(cells, value, q, prior):
    for k in ('all',f'q{q}'):
        tally(cells[k],value,q,prior)
        cells[k]['new_false_quiet'] += int(q != 0 and value == 1 and prior != 1)


def paired(cells, matches, labels, values):
    for phase, left, right in matches:
        check(labels[left]==0 and labels[right]==phase)
        both = values[left]==1 and values[right]==1<<phase
        wrong = not values[left]&1 or not values[right]&(1<<phase)
        for k in ('all', f'q{phase}'):
            cells[k].update(n=1,right=int(both),excluded=int(wrong))


def decision(prior, current, old_pairs, new_pairs):
    result = compare(prior, current, old_pairs, new_pairs)
    result['new_false_quiet'] = current['all']['new_false_quiet']
    result['passed'] = result['passed'] and not result['new_false_quiet']
    return result


def score(root):
    doc = forecasts()
    frozen = plan.driver.forecasts()
    chronology.provenance(root)
    scores, pairs, trans, order, outside = (defaultdict(lambda:defaultdict(Counter))
                                           for _ in range(5))
    delays = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    per_run, exposure, results = {}, defaultdict(Counter), {}
    for i, record in enumerate(model.b.m.source(root)):
        refs = reference(record)
        intervals = list(timing.segments(record, refs, Counter()))
        matched = list(matching(refs,False))
        labels = [x[3] for x in refs]
        ordered = [x[4] if tag=='before' else x[3] for tag,x in
                   zip(chronology.ordering(record),refs,strict=True)]
        for mode in MODES:
            base = recover(frozen['entries'][f'r08b/{i}'][1][mode][1:],3)[2]
            group = doc['entries'][str(i)][mode]
            for label,n,values,nominal in views(group,base):
                tag = mode+'/'+label
                run = Counter()
                exposure[tag]['bits'] += n
                for j,(value,prior,q) in enumerate(zip(values,base,labels,strict=True)):
                    check((prior & value)==value and (prior==value or value in (1,8)))
                    account(scores[tag],value,q,prior)
                    account(order[tag],value,ordered[j],prior)
                    if not refs[j][5]:
                        account(outside[tag],value,q,prior)
                    tally(run,value,q,prior)
                    exposure[tag]['different'] += int(value!=nominal[j])
                    exposure[tag]['changed'] += int(value!=prior)
                    run['new_false_quiet'] += int(q!=0 and value==1 and prior!=1)
                changes(intervals,refs,values,trans[tag],delays[tag])
                paired(pairs[tag],matched,labels,values)
                run['pairs'] = sum(values[l]==1 and values[r]==1<<q for q,l,r in matched)
                per_run[f'{i}/{tag}'] = run
    benchmark = read('score168')
    for tag in scores:
        mode = tag.split('/')[0]
        anchor = mode+'/observed/base'
        prior = benchmark['scores']['r08b/'+mode+'/chosen']
        for k, row in prior.items():
            check(all(row[field]==scores[anchor][k][field] for field in
                      ('total','right','excluded','unknown','quiet')))
        check(pairs[anchor]==benchmark['pairs'][mode+'/chosen'])
        check(pairs[tag]['all']['n']==328 and trans[tag]['all']['changes']==108
              and scores[tag]['all']['total']==6088 and outside[tag]['all']['total']==5950)
        results[tag] = decision(scores[anchor],scores[tag],pairs[anchor],pairs[tag])
        results[tag]['no_deadline'] = quality(scores[tag])
    return dict(seal=PIN, pins={p.name:digest(p) for p in (Path(__file__),
                HERE/'score168.py',HERE/'score168.json',HERE/'score160.py')},
                counts=doc['counts'],scores=scores,order=order,outside=outside,
                transitions=trans,pairs=pairs,per_run=per_run,comparisons=results,
                exposure=exposure,corporate_validation=False,receipt_measured=False)


if __name__ == '__main__':
    save('score169',score(Path(sys.argv[1])),sys.argv[2:])
