"""Frozen attribute-only input. No clock, error, category or corrected edge fields."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_parent import Link, train, attribute, valid_link
from read125 import cohort, documents

NAMES = ('direct', 'receiver', 'both')


def clean(trace):
    return not any(t['key'] == 'crisp.op_kind' and t['value'] == 'test'
                   for s in trace['spans'] for t in s['tags'])


def edges(trace, *, initial):
    tid = trace['traceID']
    nodes = trace['spans']
    counts = Counter(s['spanID'] for s in nodes if s['traceID'] == tid)
    ops = {s['spanID']: (trace['processes'][s['processID']]['serviceName'], s['operationName'])
           for s in nodes if s['traceID'] == tid and counts[s['spanID']] == 1}
    choices, rejected = {}, Counter()
    for node in nodes:
        cid = node['spanID']
        if cid not in ops or node['traceID'] != tid:
            rejected['nonunique_child'] += 1
            continue
        tags = {t['key']: t['value'] for t in node['tags']} if initial else {}
        refs = {(r['traceID'], tags.get('crisp.original_parent', r['spanID']),
                 tags.get('crisp.original_ref_type', r['refType'])) for r in node['references']}
        if len(refs) != 1:
            rejected['several' if refs else 'no_ref'] += 1
            continue
        reftrace, pid, kind = next(iter(refs))
        if reftrace != tid or pid not in ops:
            rejected['unbound_parent'] += 1
            continue
        link = Link(tid, cid, pid, kind, ops[pid], ops[cid])
        if not valid_link(link):
            rejected['invalid'] += 1
            continue
        choices[cid] = link
    return choices, rejected


def calibration(data, skip):
    for trace in documents(data):
        if trace['traceID'] in skip or not clean(trace):
            continue
        target, _ = edges(trace, initial=False)
        old, _ = edges(trace, initial=True)
        for cid, link in old.items():
            yield link, target.get(cid)


def models(data, skip):
    pairs = list(calibration(data, skip))
    return (None, train(pairs, False), train(pairs, True))


def predict(trace, filters):
    old, reasons = edges(trace, initial=True)
    predictions = {i: (attribute(v), attribute(v, filters[1]), attribute(v, filters[2], True))
                   for i, v in old.items()}
    return predictions, reasons


def cohort_info(root):
    data, dev, s1 = cohort(root/'trace1_aa')
    held, test, s2 = cohort(root/'trace2_aa')
    skip = {i for i in dev.keys() | test.keys() if dev[i]+test[i] != 1}
    fit = models(data, skip)
    info = dict(prefix_sha256=[s1,s2], documents=[sum(dev.values()),sum(test.values())],
                skipped=[sum(dev[i] for i in skip),sum(test[i] for i in skip)],
                permitted=[len(fit[1]),len(fit[2])])
    return info, fit, skip, held


def freeze(root):
    info, fit, skip, held = cohort_info(root)
    reasons, decisions = Counter(), Counter()
    digest = hashlib.sha256()
    for trace in documents(held):
        if trace['traceID'] in skip or not clean(trace):
            continue
        table, rejected = predict(trace, fit)
        reasons.update(rejected)
        for key in sorted(table):
            row = table[key]
            digest.update(json.dumps([trace['traceID'],key,row],separators=(',',':')).encode()+b'\n')
            for name, result in zip(NAMES,row):
                decisions[name+'_'+result.reason] += 1
    return dict(info, initial_rejected=reasons, choices=decisions, predictions_sha256=digest.hexdigest())


if __name__ == '__main__':
    report = freeze(Path(sys.argv[1]))
    with Path(sys.argv[2]).open('x', encoding='utf-8', newline='\n') as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)
    print(report)
