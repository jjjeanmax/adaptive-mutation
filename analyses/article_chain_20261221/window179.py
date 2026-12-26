"""Audit timing on the frozen second series without changing reference labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import order179 as order
import score179t as s
import score179u as paired
from score179t import c, check, digest, HERE, save

PIN = 'a07d2cd8b9f7d473fa5d23a7c424d84050a8fc144b839b638b1e62f355e552a0'


def audit(root):
    check(digest(HERE/'score179u.json') == PIN)
    doc = c.read('score179u')
    check(doc['time'] == paired.TIME)
    order.order.provenance(root)
    records = iter(c.model.b.m.source(root))
    results, extra, transitions = defaultdict(Counter), defaultdict(Counter), Counter()
    prior = -1
    for i, tag, lost, expected, tape in s.verified(paired.run, 'times179u', paired.TIME):
        if i != prior:
            check(i == prior+1)
            rec, prior = next(records), i
            refs = s.reference(rec)
            labels = order.order.ordering(rec, stats=Counter())
            raw, _ = order.classify(rec, refs, labels, False)
            causal, counts = order.classify(rec, refs, labels, True)
            transitions.update(counts)
        pos = 0
        for first, second, messages in tape:
            for j in range(len(first)):
                before, last, _ = expected[pos]
                for method, (_, _, columns) in zip(s.METHODS, messages, strict=True):
                    row = columns[1][1][j]
                    x, y = first[j][7], second[j][7]
                    window = s.bounds(row, x, y)
                    timely = bool(window['delivered'])
                    for ref, groups in (('primary', raw), ('ordering', causal)):
                        q, placement, _ = groups[pos]
                        correct = last == 1 << q
                        mistake = not (last & (1 << q))
                        for part in ('all', 'q'+str(q), placement, placement+'/q'+str(q)):
                            key = f'{tag}/{method}/{ref}/{part}'
                            results[key].update(n=1, correct=correct, excluded=mistake,
                                on_time=timely and correct, wrong=timely and mistake,
                                delivered=timely, possible=window['primary_possible'],
                                correct_in_window=correct and bool(window['primary_possible']))
                        if last != before:
                            check(before == 63)
                            d = extra[f'{tag}/{method}/{ref}']
                            d.update(correct=correct,excluded=mistake,on_time=timely and correct)
                            d.update(window)
                pos += 1
        check(pos == len(refs) == len(expected))
        if i == 11:
            for method in s.METHODS:
                for part in ('all', *(f'q{k}' for k in range(6))):
                    direct = results[f'{tag}/{method}/primary/{part}']
                    base = doc['scores'][f'{tag}/last/{method}/{part}']
                    check(direct['n'] == base['n'] and direct['on_time'] == base['primary']
                          and direct['correct'] == base['issue_right']
                          and direct['wrong'] == base['timely_exclusions'])
                check(results[f'{tag}/{method}/primary/all']['possible']
                      == doc['windows'][f'{tag}/{method}']['primary_possible'])
    check(next(records,None) is None)
    for k, row in extra.items():
        check(row['n'] == row['correct'] + row['excluded'])
        check(row['n'] == sum(row[field] for field in
                               ('closed', 'one_step', 'sampling', 'absent', 'delivered')))
        if k.endswith('/primary'):
            tag = k.split('/')
            before = doc['scores']['/'.join(tag[:2]+['repeat',tag[2],'all'])]
            after = doc['scores']['/'.join(tag[:2]+['last',tag[2],'all'])]
            check(after['primary']-before['primary'] == row['on_time'])
            check(after['issue_right']-before['issue_right'] == row['correct'])
    return dict(time=paired.TIME, score=PIN, results=results, changes=extra,
                ordered_transitions=transitions, corporate_validation=None)


if __name__ == '__main__':
    save('window179',audit(Path(sys.argv[1])),sys.argv[2:])
