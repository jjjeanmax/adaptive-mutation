"""Aggregate a local GUIDE_Test.csv. No network, response actions, or exported event rows."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
from fractions import Fraction
from hashlib import file_digest
import json
from math import fsum
from pathlib import Path
from statistics import median

LEVELS = ('category', 'detector_title', 'evidence')
TP, BP, FP = 'TruePositive', 'BenignPositive', 'FalsePositive'
GRADES = (TP, BP, FP)
SPLITS = ('Public', 'Private')
SUMMARY = Path(__file__).with_name('aggregate.json')


def check(ok, text):
    if not ok:
        raise ValueError(text)


class Incident:
    __slots__ = ('grade', 'usage', 'when', 'tokens', 'first_rows', 'first_alerts', 'total')

    def __init__(self, grade, usage):
        self.grade, self.usage = grade, usage
        self.when = None
        self.tokens = set()
        self.first_rows = self.total = 0
        self.first_alerts = set()

    def add(self, grade, usage, stamp, token, alert):
        self.total += 1
        if grade != self.grade:
            self.grade = None
        if usage != self.usage:
            self.usage = None
        if stamp is None:
            self.when = -1  # At least one row cannot be chronologically placed.
            return
        if self.when is None or stamp < self.when:
            self.tokens.clear()
            self.first_alerts.clear()
            self.first_rows = 0
            self.when = stamp
        if self.when == stamp:
            self.tokens.add(token)
            self.first_rows += 1
            self.first_alerts.add(alert)


def stamp_of(raw):
    if not raw:
        return None
    check(raw.endswith('Z'), 'only UTC timestamps are supported')
    dt = datetime.fromisoformat(raw[:-1] + '+00:00')
    check(len(raw) <= 27, 'sub-microsecond precision not supported')
    return ((dt.toordinal() * 86400 + dt.hour * 3600 + dt.minute * 60 + dt.second)
            * 1000000 + dt.microsecond)


def absorb(lines, progress=False):
    data = csv.reader(lines, strict=True)
    names = next(data)
    check(len(names) == len(set(names)), 'duplicate header')
    # No use of remediation, outcome, last verdict or user/device values as inputs.
    cols = list(map(names.index, ('OrgId', 'IncidentId', 'AlertId', 'Timestamp',
                    'IncidentGrade', 'Usage', 'Category', 'DetectorId', 'AlertTitle',
                    'MitreTechniques', 'EntityType', 'EvidenceRole')))
    cases, tokens, stamps = {}, {}, {}
    histogram = Counter()
    for i, row in enumerate(data, 1):
        check(len(row) == len(names), 'row width')
        org, incident, alert, ts, grade, usage, *parts = (row[j] for j in cols)
        check(org.isdecimal() and incident.isdecimal() and alert.isdecimal(), 'missing identifier')
        histogram[grade if grade in GRADES else 'other'] += 1
        key = (int(org), int(incident))
        if key not in cases:
            cases[key] = Incident(grade, usage)
        token = tuple(parts)
        if ts not in stamps:
            if len(stamps) > 250000:
                stamps.clear()
            stamps[ts] = stamp_of(ts)
        cases[key].add(grade, usage, stamps[ts], tokens.setdefault(token, token), int(alert))
        if progress and i % 1000000 == 0:
            print('input rows', i, 'cases so far', len(cases), flush=True)
    check(bool(cases), 'no observations')
    return cases, dict(histogram)


def descriptor(task, width):
    return tuple(sorted({item[:width] for item in task.tokens}))


def fractional(cells, pos, neg):
    """Fractional upper bound for successes(pos) at <= floor(Nneg/20) exclusions."""
    points = [(c[pos], c[neg]) for c in cells.values() if c[pos]]
    limit = sum(c[neg] for c in cells.values()) // 20
    # Buying lower-cost groups first is optimal in the relaxed problem.
    points.sort(key=lambda t: Fraction(t[1], t[0]))
    remain = limit
    score = Fraction()
    for positive, negative in points:
        if negative <= remain:
            score += positive
            remain -= negative
        else:
            score += Fraction(positive * remain, negative)
            break
    n = sum(p for p, _ in points)
    return dict(n=n, allowed_other_exclusions=limit, required=(4*n+4)//5,
                relaxed=[score.numerator, score.denominator], upper=score.numerator//score.denominator)


def bounds(local):
    joint = [k for k, c in local.items() if c[TP] and c[BP]]
    twos = sum(min(c[TP], c[BP]) for c in local.values())
    tp, bp, fp = (sum(c[g] for c in local.values()) for g in GRADES)
    return dict(cases=tp+bp+fp, tp=tp, bp=bp, fp=fp,
                cells=len(local), singleton_cells=sum(sum(c.values()) == 1 for c in local.values()),
                mixed_tp_bp=len(joint), organizations_with_mixed=len({key[0] for key in joint}),
                in_mixed={g:sum(local[k][g] for k in joint) for g in GRADES},
                disjoint_opposite_pairs=twos, max_binary=tp+bp-twos,
                max_three=sum(max(c.values()) for c in local.values()),
                tp_limit=fractional(local, TP, BP), bp_limit=fractional(local, BP, TP))


def count_local(cases, width):
    counts = defaultdict(Counter)
    for (org, _), case in cases.items():
        counts[org, descriptor(case, width)][case.grade] += 1
    return counts

def summary(scored):
    bins = [dict(n=0, tp=0, terms=[]) for _ in range(10)]
    losses, outcomes, confident = defaultdict(list), Counter(), Counter()
    total = unsupported = 0
    for org, yes, no, pos, size, fallback in scored:
        check(0 <= pos <= size and size > 0, 'need another organization with both classes pooled')
        n = yes + no
        total += n
        unsupported += fallback * n
        # Form integer numerators before division. Pool terms without
        # accumulating order-dependent drift when a cell is subdivided.
        losses[org].append((yes * (size-pos)**2 + no * pos**2) / size**2)
        cell = bins[min(9, (10*pos)//size)]
        cell['n'] += n
        cell['tp'] += yes
        cell['terms'].append(n * pos / size)
        one = 2*pos >= size
        outcomes['true_positive' if one else 'false_negative'] += yes
        outcomes['false_positive' if one else 'true_negative'] += no
        signal = 'tp' if 20*pos >= 19*size else 'bp' if 20*pos <= size else 'both'
        confident['tp_as_'+signal] += yes
        confident['bp_as_'+signal] += no
    check(total and sum(outcomes.values()) == sum(confident.values()) == total, 'scoring denominator')
    risk = {org: fsum(terms) for org, terms in losses.items()}
    for cell in bins:
        cell['sum_p'] = fsum(cell.pop('terms'))
    ece = fsum(abs(c['sum_p'] - c['tp']) for c in bins)/total
    brier = fsum(risk.values())/total
    for cell in bins:
        cell['sum_p'] = round(cell['sum_p'], 9)
    return dict(n=total, organizations=len(risk), fallback_n=unsupported,
                brier=round(brier, 12), ece10=round(ece, 12), bins=bins,
                hard=dict(outcomes), selective=dict(confident)), risk


def validate(local):
    # Leave-one-organization-out by subtraction. Each incident has weight one.
    world, company, signatures = Counter(), defaultdict(Counter), defaultdict(Counter)
    for (org, sig), c in local.items():
        world.update(c)
        company[org].update(c)
        signatures[sig].update(c)
    def rows(use_sig):
        for (org, sig), c in sorted(local.items()):
            if not (c[TP] or c[BP]):
                continue
            support = signatures[sig]
            pos, neg = support[TP] - c[TP], support[BP] - c[BP]
            empty = (pos+neg == 0)
            if empty or not use_sig:
                pos = world[TP] - company[org][TP]
                neg = world[BP] - company[org][BP]
            yield org, c[TP], c[BP], pos, pos+neg, use_sig and empty
    plain, base = summary(rows(False))
    result, score = summary(rows(True))
    ns = {o:company[o][TP] + company[o][BP] for o in base}
    check(base.keys() == score.keys(), 'organization sets differ')
    for data, values in ((plain, base), (result, score)):
        data['macro_brier'] = round(fsum(value/ns[o] for o,value in values.items())/len(ns), 12)
    changes = [round((score[o] - base[o])/ns[o], 12) for o in base]
    compare = dict(better=sum(x<0 for x in changes), worse=sum(x>0 for x in changes),
                   tied=changes.count(0), median=round(median(changes),12))
    check(sum(compare[k] for k in ('better','worse','tied')) == len(ns), 'incomplete comparison')
    return dict(baseline=plain, profile=result, organizations=compare)


def report(cases, histogram):
    check(sum(histogram.values()) == sum(c.total for c in cases.values()), 'count mismatch')
    valid = {k:c for k,c in cases.items() if c.when is not None and c.when>=0 and c.grade in GRADES}
    profile = dict(cases=len(cases), organizations=len({k[0] for k in cases}),
                   input_rows=sum(histogram.values()), rows_by_grade=histogram,
                   invalid_or_unknown_time=sum(c.when is None or c.when<0 for c in cases.values()),
                   inconsistent_grade=sum(c.grade is None for c in cases.values()),
                   unknown_grade=sum(c.grade not in GRADES and c.grade is not None for c in cases.values()),
                   inconsistent_usage=sum(c.usage is None for c in cases.values()),
                   unrecognized_usage=sum(c.usage is not None and c.usage not in SPLITS for c in cases.values()),
                   eligible=len(valid), first_rows=sum(c.first_rows for c in valid.values()),
                   distinct_first_alerts=sum(len(c.first_alerts) for c in valid.values()),
                   tied_first_alerts=sum(len(c.first_alerts)>1 for c in valid.values()),
                   multiple_first_rows=sum(c.first_rows>1 for c in valid.values()))
    profile['extra_first_rows'] = profile['first_rows']-profile['distinct_first_alerts']
    result = dict(quality=profile)
    for name in ('all', *SPLITS):
        sample = valid if name=='all' else {k:c for k,c in valid.items() if c.usage==name}
        record = {'included':len(sample),'orgs':len({k[0] for k in sample})}
        for level, width in zip(LEVELS,(1,3,6)):
            local = count_local(sample, width)
            record[level] = dict(bounds=bounds(local), **validate(local))
            check(record[level]['bounds']['cases'] == len(sample), 'invalid grouping')
        result[name] = record
    return result


def calculate(path):
    with path.open('rb') as raw:
        pin = file_digest(raw, 'sha256').hexdigest()
    with path.open('r', encoding='utf-8-sig', newline='') as stream:
        cases, histogram = absorb(stream, progress=True)
    data = report(cases, histogram)
    with path.open('rb') as raw:
        check(pin == file_digest(raw, 'sha256').hexdigest(), 'CSV changed during analysis')
    return dict(source_sha256=pin, **data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    computed = calculate(args.csv)
    if args.record:
        with SUMMARY.open('x',encoding='utf-8',newline='\n') as out:
            json.dump(computed, out, sort_keys=True, indent=2)
            out.write('\n')
    check(computed == json.loads(SUMMARY.read_bytes()), 'published aggregate mismatch')
    print(computed['quality'])
