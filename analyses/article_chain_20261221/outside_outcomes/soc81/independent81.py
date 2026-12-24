"""Independent, aggregate-only recount for the 60-minute GUIDE Test v2 window.

Run with Python 3.11+ and a local GUIDE_Test.csv as the only argument.
Like series 71, a tie at 1/2 predicts TP and an exact bin edge belongs
to the upper bin, except for 1. No source records are saved or printed.
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from hashlib import file_digest
from math import fsum
from pathlib import Path


PIN = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
FIELDS = ('Category', 'DetectorId', 'AlertTitle', 'MitreTechniques', 'EntityType', 'EvidenceRole')
OBJECT = dict(User='AccountObjectId', Machine='DeviceId', MailMessage='NetworkMessageId', File='Sha256')
STATES = ('no_detector', 'incomparable', 'different', 'same')
GRADES = ('BenignPositive', 'TruePositive')


def check(ok):
    if not ok:
        raise ValueError('inconsistent source or comparison')


def read(path):
    with path.open('rb') as binary:
        check(file_digest(binary, 'sha256').hexdigest() == PIN)
    alerts = defaultdict(list)
    grades = {}
    nonmatching = defaultdict(dict)
    profiles = {}
    with path.open(encoding='utf-8-sig', newline='') as src:
        reader = csv.reader(src)
        header = next(reader)
        org, incident, stamp, alert, label = map(header.index,
            ('OrgId', 'IncidentId', 'Timestamp', 'AlertId', 'IncidentGrade'))
        a,b,c,d,e,f = map(header.index, FIELDS)
        columns = {t:header.index(name) for t,name in OBJECT.items()}
        for line in reader:
            owner = int(line[org])
            key = owner, int(line[incident])
            check(len(line[stamp]) == 24 and line[stamp].endswith('Z'))
            check(grades.setdefault(key, line[label]) == line[label])
            record = line[a], line[b], line[c], line[d], line[e], line[f]
            profile = profiles.setdefault(record, record)
            kind = profile[4]
            value = line[columns[kind]] if kind in columns else ''
            alerts[key].append((line[stamp], line[alert], profile, value))
            if owner % 5 <= 2:
                # Count distinct training organizations without looking at verdicts.
                for t, field in columns.items():
                    if kind != t and line[field]:
                        found = nonmatching[t]
                        if found.setdefault(line[field], owner) != owner:
                            found[line[field]] = None
    check(len(alerts) == 303220)
    return alerts, grades, {k:{v for v,o in table.items() if o is None}
                            for k,table in nonmatching.items()}


def summarize(events, suppressed):
    # All times in this pinned CSV are UTC with millisecond precision.
    first = min(t for t,*_ in events)
    end = datetime.fromisoformat(first) + timedelta(hours=1)
    threshold = end.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    descriptions, alert_ids, detectors = set(), set(), set()
    initial, later = defaultdict(set), defaultdict(set)
    new_detector = False
    for t, alert, signature, value in events:
        if t == first:
            descriptions.add(signature)
            alert_ids.add(alert)
            detectors.add(signature[1])
            if value and value not in suppressed[signature[4]]:
                initial[signature[4]].add(value)
    for t, alert, signature, value in events:
        if first < t < threshold and alert not in alert_ids and signature[1] not in detectors:
            new_detector = True
            if value and value not in suppressed[signature[4]]:
                later[signature[4]].add(value)
    kinds = initial.keys() & later.keys()
    state = int(new_detector) + bool(kinds) + any(initial[k] & later[k] for k in kinds)
    return frozenset(descriptions), state


def report(observations):
    sizes = Counter()
    frequencies = Counter()
    for label, state, positives, support in observations:
        sizes[state,label] += 1
        frequencies[positives,support,label] += 1
    n = sum(sizes.values())
    check(n > 0)
    bins = [[] for _ in range(10)]
    squared, correct, ties = [], 0, 0
    for (p, m, label), count in frequencies.items():
        residual = p - m * label
        squared.append(count * residual**2 / m**2)
        bins[min(9, 10*p//m)].append(count * residual / m)
        correct += count * ((2*p >= m) == label)
        ties += count * (2*p == m)
    return dict(n=n, groups={s:{g:sizes[i,y] for y,g in enumerate(GRADES)}
                             for i,s in enumerate(STATES)}, correct=correct, ties=ties,
                brier=fsum(squared)/n, ece=fsum(abs(fsum(b)) for b in bins)/n)


def recount(path):
    events, grades, suppressed = read(path)
    counts = defaultdict(Counter)
    conflicts = defaultdict(Counter)
    groups = defaultdict(list)
    training = Counter()
    for (org,incident), label in grades.items():
        batch = events.pop((org,incident))
        if label not in GRADES:
            check(label == 'FalsePositive')
            continue
        desc, state = summarize(batch, suppressed)
        outcome = GRADES.index(label)
        conflicts[org,desc][outcome] += 1
        if org % 5 <= 2:
            training[state, label] += 1
            for entry in (None, desc, (desc,state)):
                counts[entry][outcome] += 1
        else:
            groups[org%5].append((desc,state,outcome))
    pairs = sum(min(c[0],c[1]) for c in conflicts.values())
    check(pairs == 3671)

    def predictions(rows):
        for desc,state,outcome in rows:
            hist = counts.get((desc,state))
            if not hist or hist.total() < 20:
                hist = counts.get(desc, counts[None])
            yield outcome, state, hist[1], hist.total()

    return dict(cases=len(grades), contradictory_pairs=pairs,
                excluded_values={k:len(v) for k,v in suppressed.items()},
                reference={s:{g:training[i,g] for g in GRADES} for i,s in enumerate(STATES)},
                control=report(predictions(groups[3])), final=report(predictions(groups[4])))


if __name__ == '__main__':
    print(json.dumps(recount(Path(sys.argv[1])), indent=2))
