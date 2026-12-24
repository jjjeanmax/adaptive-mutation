"""Prespecified diagnostic on a local GUIDE v2 Test CSV. Aggregate exports only."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import file_digest
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'soc71'))
import history71 as base
from guide import check, stamp_of, TP, BP, FP
from workflow_phase_review import task_repeat_evidence as rep

HORIZONS = (60, 5, 1440)
FIELDS = {'User': 'AccountObjectId', 'Machine': 'DeviceId',
          'MailMessage': 'NetworkMessageId', 'File': 'Sha256'}
OUTPUT = HERE/'result.json'


def read(lines):
    reader = csv.reader(lines, strict=True)
    names = next(reader)
    check(len(names) == len(set(names)), 'duplicate field')
    cols = list(map(names.index, ('OrgId', 'IncidentId', 'AlertId', 'Timestamp', 'IncidentGrade',
                                  'Category', 'DetectorId', 'AlertTitle', 'MitreTechniques',
                                  'EntityType', 'EvidenceRole')))
    entities = {kind: names.index(field) for kind, field in FIELDS.items()}
    codes, times, cases, labels, first = {}, {}, {}, {}, {}
    objects = {}
    elsewhere, excluded = {}, set()
    row_count = 0
    for row in reader:
        row_count += 1
        check(len(row) == len(names), 'row width')
        org, incident, alert, ts, grade, *parts = (row[i] for i in cols)
        check(org.isdecimal() and incident.isdecimal() and alert.isdecimal()
              and parts[1].isdecimal() and ts and grade in (TP, BP, FP), 'unusable input')
        key = (int(org), int(incident))
        check(labels.setdefault(key, grade) == grade, 'different case grades')
        if ts not in times:
            if len(times) > 250000:
                times.clear()
            times[ts] = stamp_of(ts)
        time = times[ts]
        entity = parts[4]
        if base.sample(key[0]) == 'fit':
            # Values used for other types in multiple fitting organizations
            # can be common fillers. Never learn these from the validation sets.
            for k, index in entities.items():
                if k == entity or not row[index]:
                    continue
                obj = (k, row[index])
                if obj not in excluded and elsewhere.setdefault(obj, key[0]) != key[0]:
                    excluded.add(obj)
        obj = None
        if entity in entities and row[entities[entity]].strip():
            value = (entity, row[entities[entity]])
            obj = objects.setdefault(value, value)
        token = tuple(parts)
        token = codes.setdefault(token, token)
        if key not in cases:
            cases[key] = set()
            first[key] = time
        if time < first[key]:
            first[key] = time
        cases[key].add((time, int(alert), token, obj))
    return cases, first, labels, excluded, row_count


def prefixes(cases, first, excluded):
    # All rows within a case are owned by one OrgId. Case order is immaterial.
    keys = {}
    features = {str(h): {} for h in HORIZONS}
    features['raw'] = {}
    for key, rows in cases.items():
        when = first[key]
        keys[key] = tuple(sorted({token for t, _, token, _ in rows if t == when}))
        receipts = [(key, t, alert, token[1], obj) for t, alert, token, obj in rows]
        for window, table in features.items():
            n = 60 if window == 'raw' else int(window)
            table[key] = rep.at_cut(key, receipts, when+n*60000000,
                                    excluded=() if window == 'raw' else excluded)
    return keys, features


def transition(grades, left, right):
    def answer(value):
        hits, n, _ = value
        return 1 if 20*hits >= 19*n else 0 if 20*hits <= n else None

    def position(choice, actual):
        return 2 if choice is None else int(choice != actual)

    counts = {name: [[0]*3 for _ in range(3)] for name in ('tp','bp')}
    for key, label in grades.items():
        a = position(answer(left[key]), label)
        b = position(answer(right[key]), label)
        counts['tp' if label else 'bp'][a][b] += 1
    return counts


def summarize(grades, first_keys, features):
    fitted, total = base.train(grades, first_keys)
    dest = {k: (*total, False) for k in grades if base.sample(k[0]) != 'fit'}
    reference = base.estimate(first_keys, fitted, 1, dest)
    subsets = {s: {k: grades[k] for k in dest if base.sample(k[0]) == s}
               for s in ('control','test')}
    out = dict(baseline={s: base.metrics(g, reference, reference) for s,g in subsets.items()},
               mixed=base.groups_report(base.group_counts(grades, first_keys)), windows={})
    for window, table in features.items():
        part = dict(models={}, groups={}, states={}, paired={})
        for side, sub in subsets.items():
            part['states'][side] = {name: [sum(table[k].relation == c and y == label
                                                 for k,y in sub.items()) for c in range(4)]
                                    for label,name in ((1,'tp'),(0,'bp'))}
        models = {'base': reference}
        for name in ('another_alert','detector','availability','relation'):
            enriched = {k: (first_keys[k], getattr(table[k], name)) for k in grades}
            part['groups'][name] = base.groups_report(base.group_counts(grades, enriched))
            counts, _ = base.train(grades, enriched)
            pred = base.estimate(enriched, counts, 20, reference)
            models[name] = pred
            part['models'][name] = {s: base.metrics(g, pred, reference) for s,g in subsets.items()}
        for name in ('base','detector','availability'):
            left, right = models[name], models['relation']
            part['paired'][name] = {}
            for side, sub in subsets.items():
                part['paired'][name][side] = dict(
                    full_vs_control=base.metrics(sub, right, left),
                    full_to_control=transition(sub, right, left))
        part['subsets'] = {}
        for tag, low in (('new_detector', 1), ('comparable', 2)):
            part['subsets'][tag] = {}
            for side, sub in subsets.items():
                g = {k:y for k,y in sub.items() if table[k].relation >= low}
                part['subsets'][tag][side] = {
                    name: base.metrics(g,pred,models['availability'])
                    for name,pred in models.items() if name != 'another_alert'}
        out['windows'][window] = part
    return out


def calculate(path):
    def pin():
        with path.open('rb') as f:
            check(file_digest(f, 'sha256').hexdigest() == base.SHA, 'wrong CSV')
    pin()
    with path.open('r', encoding='utf-8-sig', newline='') as f:
        cases, first, labels, excluded, n = read(f)
    pin()
    check(n == 4147992 and len(cases) == 303220, 'incomplete data')
    print(n, 'rows;', len(cases), 'incidents', flush=True)
    keys, features = prefixes(cases, first, excluded)
    del cases, first
    grades = {k: int(y == TP) for k,y in labels.items() if y != FP}
    results = summarize(grades, keys, features)
    check(results['mixed']['pairs'] == 3671, 'baseline pairing')
    prior = json.loads(base.FILE.read_bytes())['scores']['base']
    for side in ('control','test'):
        check(results['baseline'][side] == prior[side], 'baseline score')
    scores = results['windows']['60']['models']
    passed = all(scores['relation'][side][metric] < scores[control][side][metric]
                 for side in ('control','test') for control in ('detector','availability')
                 for metric in ('brier','ece'))
    return dict(sha256=base.SHA, rows=n, cases=len(labels), excluded_alias_counts=dict(
        Counter(k for k,_ in excluded)), grades=dict(Counter(labels.values())),
        improves_both_on_both=passed, **results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv',type=Path)
    parser.add_argument('--record',action='store_true')
    args=parser.parse_args()
    result=calculate(args.csv)
    if args.record:
        with OUTPUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')
    check(result == json.loads(OUTPUT.read_bytes()),'stored aggregates differ')
    print('improves both on both:',result['improves_both_on_both'])
