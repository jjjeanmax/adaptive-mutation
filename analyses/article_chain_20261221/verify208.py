"""Independent aggregate audit for PLAN208. No model or scoring imports.

Pass GUIDE_Test.csv alone for the reference audit. Supply GUIDE_Train.csv
as a second argument only after predictions have been frozen in sealed208.json.
No case, signature, organization identifier or individual prediction is exported.
"""
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from fractions import Fraction
from operator import itemgetter
from pathlib import Path


TEST_SHA = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
TRAIN_BYTES = 2425409087
FIELDS = ('Category', 'DetectorId', 'AlertTitle', 'MitreTechniques',
          'EntityType', 'EvidenceRole')
TP, BP, FP, BOTH = 1, 2, 4, 3
GRADES = {'TruePositive': TP, 'BenignPositive': BP, 'FalsePositive': FP}
LABELS = {TP: 'TP', BP: 'BP', FP: 'FP'}
METHODS = ('pooled', 'equal', 'pooled_min2', 'equal_min2', 'leave_one_out')


def require(condition):
    if not condition:
        raise ValueError('Input failed an integrity or consistency check')


def read_cases(path, expected, known=None):
    """Conditional streaming index. Keep only the earliest tied observations.

    Shared organizations in the second file need only case counts, not cards.
    Intern row tuples within a file to avoid retaining per-incident CSV strings.
    """
    initial = path.stat()
    with path.open('rb') as raw:
        require(hashlib.file_digest(raw, 'sha256').hexdigest() == expected)
    orgs, shared, cases, atoms = set(), set(), {}, {}
    with path.open('r', encoding='utf-8-sig', newline='') as source:
        rows = csv.reader(source)
        header = next(rows)
        require(len(header) == len(set(header)))
        card = itemgetter(*(header.index(k) for k in FIELDS))
        info = itemgetter(*(header.index(k) for k in
                            ('OrgId', 'IncidentId', 'Timestamp', 'IncidentGrade')))
        n = 0
        for n, row in enumerate(rows, 1):
            require(len(row) == len(header))
            org, ref, stamp, label = info(row)
            org, ref = int(org), int(ref)
            require(0 <= org < 2**32 and 0 <= ref < 2**32)
            key = (org << 32) | ref
            orgs.add(org)
            if known is not None and org in known:
                shared.add(key)
                continue
            require(len(stamp) == 24 and stamp[10] == 'T' and stamp.endswith('Z'))
            grade = GRADES.get(label, 8)
            case = cases.get(key)
            if case is not None:
                case[1] |= grade
                if stamp > case[0]:
                    continue
            token = atoms.setdefault(card(row), len(atoms))
            if case is None:
                cases[key] = [stamp, grade, token]
            elif stamp < case[0]:
                case[0], case[2] = stamp, token
            elif type(case[2]) is int:
                if case[2] != token:
                    case[2] = {case[2], token}
            else:
                case[2].add(token)
    final = path.stat()
    require((initial.st_size, initial.st_mtime_ns) == (final.st_size, final.st_mtime_ns))
    require(n > 0)
    return n, orgs, shared, cases, tuple(atoms)


def flatten(cases, atoms):
    """Pop consumed cases so that the two phases do not retain duplicate copies."""
    while cases:
        key, (_, grade, ids) = cases.popitem()
        if type(ids) is int:
            ids = (ids,)
        full = frozenset(atoms[i] for i in ids)
        reduced = frozenset((a, d, e, f) for a, _, _, d, e, f in full)
        yield key >> 32, grade, full, reduced


def strict(p):
    if 20 * p.numerator >= 19 * p.denominator:
        return TP
    if 20 * p.numerator <= p.denominator:
        return BP
    return BOTH


def decisions(counts):
    """Each element is [TP, BP] from exactly one contributing organization."""
    votes = [Fraction(t, t + b) for t, b in counts]
    pooled = Fraction(sum(t for t, _ in counts), sum(t + b for t, b in counts))
    n = len(votes)
    total = sum(votes)
    equal = total / n
    pool, avg = strict(pooled), strict(equal)
    if n < 2:
        answers = (pool, avg, BOTH, BOTH, BOTH)
    else:
        lower = strict((total - max(votes)) / (n - 1))
        upper = strict((total - min(votes)) / (n - 1))
        answers = (pool, avg, pool, avg, lower | avg | upper)
    return answers, TP if equal >= Fraction(1, 2) else BP


def reference(path):
    n, orgs, _, cases, atoms = read_cases(path, TEST_SHA)
    seen = set(cases)
    support = [defaultdict(dict), defaultdict(dict)]
    aggregate = {}
    labels = Counter()
    for org, q, full, reduced in flatten(cases, atoms):
        labels[LABELS.get(q, 'unknown')] += 1
        if q in (TP, BP):
            for bucket in (aggregate, support[0][full], support[1][reduced]):
                bucket.setdefault(org, [0, 0])[q - 1] += 1
    default = decisions(aggregate.values())
    fallback = (default[0][:2] + (BOTH, BOTH, BOTH), default[1])
    tables = [{sig: decisions(by_org.values()) for sig, by_org in view.items()}
              for view in support]
    summary = dict(rows=n, organizations=len(orgs), cases=len(seen), labels=labels,
                   full_signatures=len(tables[0]), reduced_signatures=len(tables[1]))
    return orgs, seen, tables, fallback, summary


def held_out(path, ref):
    known, seen, tables, fallback, _ = ref
    seal = json.loads(Path(__file__).with_name('sealed208.json').read_bytes())
    require(path.stat().st_size == TRAIN_BYTES)
    n, orgs, shared, cases, atoms = read_cases(path, seal['train_sha256'], known)
    summary = dict(rows=n, organizations=len(orgs), organizations_overlap=len(orgs & known),
                   organizations_new=len(orgs - known), cases=len(shared) + len(cases),
                   cases_overlap=len(shared & seen), cases_new_orgs=len(cases))
    del shared
    results = defaultdict(lambda: defaultdict(Counter))
    counts, matched, missing, validation = Counter(), {}, Counter(), set()
    for org, q, full, reduced in flatten(cases, atoms):
        label = LABELS.get(q, 'unknown')
        counts[label] += 1
        if q in (TP, BP):
            validation.add(org)
            matched.setdefault((org, full), [0, 0])[q - 1] += 1
        views = []
        for key, table, sig in zip(('full', 'reduced'), tables, (full, reduced)):
            if sig not in table:
                missing[key + '/' + label] += 1
            answers, forced = table.get(sig, fallback)
            views.append(answers)
            if q in (TP, BP):
                results[key + '/forced_equal'][label]['correct' if q == forced else 'wrong'] += 1
        union = tuple(a | b for a, b in zip(*views))
        for view, answers in zip(('full', 'reduced', 'union'), (*views, union)):
            for name, response in zip(METHODS, answers):
                if q in (TP, BP):
                    outcome = 'uncertain' if response == BOTH else (
                        'correct' if response == q else 'wrong')
                else:
                    outcome = LABELS.get(response, 'uncertain')
                results[view + '/' + name][label][outcome] += 1
    summary.update(labels=counts, organizations_binary=len(validation),
                   matched_pairs=sum(min(t, b) for t, b in matched.values()),
                   organizations_with_pairs=len({org for (org, _), (t, b) in matched.items()
                                                 if t and b}),
                   missing=missing, verdicts=results)
    return summary


def main(args):
    if len(args) not in (1, 2) or Path(args[0]).name != 'GUIDE_Test.csv':
        raise SystemExit('verify208.py GUIDE_Test.csv [GUIDE_Train.csv]')
    reference_data = reference(Path(args[0]))
    report = {'reference': reference_data[-1]}
    if len(args) == 2:
        require(Path(args[1]).name == 'GUIDE_Train.csv')
        report['held_out'] = held_out(Path(args[1]), reference_data)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1:])
