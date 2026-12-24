"""Check parent eligibility against the authors' corrected references, offline."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from edge125 import HERE, NAMES, clean, cohort_info, documents, edges, freeze, predict
from verify_edges125 import verify


def siblings(targets, spans):
    groups = defaultdict(list)
    for cid, link in targets.items():
        groups[link.parent,link.receiver].append(cid)
    repeated, overlap = set(), set()
    for ids in groups.values():
        if len(ids) < 2:
            continue
        repeated.update(ids)
        # Compare each nonempty interval to the furthest earlier end.
        end = prev = None
        for cid in sorted(ids, key=lambda x: spans[x]['startTime']):
            start, duration = spans[cid]['startTime'], spans[cid]['duration']
            if duration <= 0:
                continue
            if end is not None and start < end:
                overlap.update((cid, prev))
            if end is None or start + duration > end:
                end, prev = start + duration, cid
    return repeated, overlap


def group():
    return dict(total=0, sync=0, rules={n:dict(correct=0, false=0, wrong_parent=0,
                      async_admitted=0, withheld_sync=0) for n in NAMES})


def increment(counts, link, output):
    sync = link.kind == 'CHILD_OF'
    counts['total'] += 1
    counts['sync'] += int(sync)
    for i, method in enumerate(NAMES):
        choice = output[i].parent if output else None
        rule = counts['rules'][method]
        good = sync and choice == link.parent
        rule['correct'] += int(good)
        rule['false'] += int(choice is not None and not good)
        rule['wrong_parent'] += int(choice is not None and choice != link.parent)
        rule['async_admitted'] += int(choice is not None and not sync)
        rule['withheld_sync'] += int(sync and choice is None)


def finalize(counts):
    base = counts['rules']['direct']
    for rule in counts['rules'].values():
        rule['correct_lost'] = base['correct']-rule['correct']
        rule['false_removed'] = base['false']-rule['false']
        rule['passes'] = (base['correct'] > 0 and rule['false_removed'] > 0
                          and 20*rule['correct'] >= 19*base['correct'])


def evaluate(traces, filters, predictor=predict):
    totals = dict(traces=0, test=0, spans=0, eligible=0, actual_sync=0, actual_async=0,
                  earlier=0, parent_ties=0, later=0, repeated=0, overlap=0)
    groups = {name:group() for name in ('all','repeated','overlap')}
    reasons, outside, time = Counter(), Counter(), Counter()
    seen, corrected = Counter(), Counter()
    for trace in traces:
        if not clean(trace):
            totals['test'] += 1
            continue
        totals['traces'] += 1
        totals['spans'] += len(trace['spans'])
        decisions, _ = predictor(trace, filters)
        targets, lost = edges(trace, initial=False)
        reasons.update(lost)
        outside.update(n for cid in decisions.keys()-targets.keys()
                       for i,n in enumerate(NAMES) if decisions[cid][i].parent is not None)
        spans = {s['spanID']:s for s in trace['spans']}
        repeated, overlap = siblings(targets,spans)
        totals['eligible'] += len(targets)
        totals['repeated'] += len(repeated)
        totals['overlap'] += len(overlap)
        differences = set()
        for cid, target in targets.items():
            output = decisions.get(cid)
            for name in ('all', 'repeated', 'overlap'):
                if name == 'all' or cid in (repeated if name == 'repeated' else overlap):
                    increment(groups[name],target,output)
            sync = target.kind == 'CHILD_OF'
            category = 'sync' if sync else 'async'
            totals['actual_'+category] += 1
            if output and output[0].parent and (not sync or output[0].parent != target.parent):
                differences.add('direct')
            child, parent = spans[cid], spans[target.parent]
            remaining = parent['startTime']+parent['duration']-child['startTime']-child['duration']
            if sync:
                totals['earlier' if remaining > 0 else 'later' if remaining < 0 else 'parent_ties'] += 1
            for eps in (0,1000,5000):
                kind = 'before' if remaining > eps else 'after' if remaining < -eps else 'near'
                time[f'{category}_{eps}_{kind}'] += 1
            for tag in child['tags']:
                if tag['key'] in ('crisp.original_parent','crisp.original_ref_type'):
                    corrected[tag['key']] += 1
        seen.update(differences)
    for counts in groups.values():
        finalize(counts)
    if sum(reasons.values())+totals['eligible'] != totals['spans']:
        raise ValueError('incomplete graph accounting')
    return dict(links=totals, groups=groups, rejected=reasons, changed=corrected,
                unscored_admissions=outside, clock=time, traces_with_direct_errors=seen['direct'])


def run(root):
    lock = json.loads((HERE/'frozen125.json').read_text(encoding='utf-8'))
    if freeze(root) != lock:
        raise ValueError('frozen predictions changed')
    _, fit, skip, held = cohort_info(root)
    def data():
        return (t for t in documents(held) if t['traceID'] not in skip)
    result = evaluate(data(), fit)
    if result['links'] != verify(data()):
        raise ValueError('independent graph counts differ')
    return result


if __name__ == '__main__':
    report = run(Path(sys.argv[1]))
    if sys.argv[2:] == ['--verify']:
        if report != json.loads((HERE/'edges125_result.json').read_text(encoding='utf-8')):
            raise ValueError('saved result mismatch')
        print('checked',report['links'])
    else:
        with Path(sys.argv[2]).open('x',encoding='utf-8',newline='\n') as stream:
            print(json.dumps(report,indent=2,sort_keys=True),file=stream)
        print(report['links'])
