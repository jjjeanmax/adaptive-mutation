"""Aggregate indistinguishability of recorded onboarding prefixes. No identifiers exported.

Source: Silva et al., FinTech 2023, 2(1), 120-137, §4.1, doi:10.3390/fintech2010009.
CC BY 4.0 as declared by the authors in the pinned repository README. The released
file and paper differ in counts. A case key is the unit here. Neither the number
of real attempts nor independence of their adjudication can be verified from the
merged release. This is not a phase label, an attack log or a forecasting model.
"""
from collections import Counter, defaultdict
from datetime import datetime
import csv
from hashlib import sha256
from io import BytesIO, TextIOWrapper
from itertools import groupby
import json
from pathlib import Path
from statistics import median
import sys
from urllib.request import urlopen
from zipfile import ZipFile

REV = '6684384fade85f62ed1e9ecdff35e4ce7462946a'
URL = f'https://raw.githubusercontent.com/Mcamilo/Onboarding-Fintech-Event-Log/{REV}/do_eventlog.zip'
SHA = 'f41b5135d9df6a67fd5443b8b871cd14b684d0f3408145e44eea638b8f028f0a'
FIELDS = ['concept:device', 'concept:name', 'time:timestamp', 'concept:status',
          'concept:fraud', 'case:concept:name']
HORIZONS = (1, 5, 15, 30)
START = 'NewLeadCreated'
END = 'OnboardingTerminated'
# Keep only input and submission activity names, never values, case keys or device.
INPUT = frozenset({
    START, 'BirthDateInsertion', 'EmailInsertion', 'GeolocationInsertion',
    'MobilePhoneNumberInsertion', 'HomeAddressInsertion', 'IncomeInsertion',
    'DocumentDataInsertion', 'PersonalInfoInsertion', 'PoliticalExpositionInsertion',
    'ProfessionInsertion', 'TermsAcceptanceInsertion', 'USPersonInsertion',
    'AssetsInsertion', 'CommercialAddressInsertion', 'DocumentPictureReference',
    'SelfiePictureReference', 'DocumentPictureRequestInsertion',
})
# Censor the whole second of a possible verdict or change in status, and all later
# events. No stop indicator or duration is ever part of the grouping key.
STOP = frozenset({END, 'ManualApproval', 'LeadApproved', 'OnboardingStateChanged',
                  'DocumentFailure', 'LeadSelfieFailure', 'SelfieAndDocumentFailure',
                  'ExternalSelfieLivenessGetProcessDivergent'})


def public_rows():
    with urlopen(URL, timeout=60) as response:
        blob = response.read(4130776)
    if len(blob) != 4130775 or sha256(blob).hexdigest() != SHA:
        raise ValueError('archive digest or size')
    with ZipFile(BytesIO(blob)) as z:
        if [(e.filename, e.file_size) for e in z.infolist()] != [('do_eventlog.csv', 52043163)]:
            raise ValueError('member')
        with TextIOWrapper(z.open('do_eventlog.csv'), encoding='utf8', newline='') as source:
            yield from csv.reader(source, strict=True)


def collect(rows):
    rows = iter(rows)
    if next(rows, None) != FIELDS:
        raise ValueError('schema')
    outcomes, statuses = {}, defaultdict(set)
    cases, kinds = defaultdict(list), set()
    event_counts = [0, 0]
    for ignored, name, stamp, status, flag, key in rows:
        if not (key and name and status and flag in ('False', 'True')):
            raise ValueError('required field')
        if len(stamp) != 25 or not stamp.endswith('+00:00') or stamp[10] != ' ':
            raise ValueError('expected UTC seconds')
        ts = int(datetime.fromisoformat(stamp).timestamp())
        y = int(flag == 'True')
        if outcomes.setdefault(key, y) != y:
            raise ValueError('inconsistent case label')
        if cases[key] and cases[key][-1][0] > ts:
            raise ValueError('unsorted case')
        statuses[key].add(status)
        cases[key].append((ts, name))
        kinds.add(name)
        event_counts[y] += 1
    if not cases:
        raise ValueError('no cases')
    data = [(v, outcomes[k]) for k, v in cases.items()]
    data.sort(key=lambda pair: pair[0][0][0])
    return data, dict(rows=sum(event_counts), rows_by_label=event_counts, kinds=len(kinds),
                      status_changes=sum(len(v)>1 for v in statuses.values()),
                      mixed_fraud_labels=0)


def split(data):
    # All starts in the boundary second go to the late set. No tuning or fitting.
    boundary = data[4*len(data)//5][0][0][0]
    early = [v for v in data if v[0][0][0] < boundary]
    late = [v for v in data if v[0][0][0] >= boundary]
    return early, late, dict(early=len(early), late=len(late),
                             tied_at_boundary=sum(v[0][0][0] == boundary for v in late),
                             earlier_still_recorded=sum(v[-1][0] >= boundary for v, _ in early))


def prefix(events, seconds):
    start = events[0][0]
    groups, stopped = [], False
    for t, bucket in groupby(events, key=lambda e: e[0]):
        if t >= start+seconds:
            break
        second = [name for _, name in bucket]
        if STOP.intersection(second):
            stopped = True
            break
        names = tuple(sorted(x for x in second if x in INPUT))
        if names:
            groups.append(names)
    return tuple(groups), stopped


def per_label_bounds(groups, totals):
    """Separate upper bounds, allowing ambiguity. Not necessarily simultaneous.

    For class j the entire signature is assigned j or left ambiguous. Its cost
    is the number excluded in the opposite class. The budget is 5% of that
    class, rounded down. A signature is indivisible, including zero-cost ones.
    """
    best = []
    for j in (0, 1):
        cap = totals[1-j] // 20
        dp = [0] * (cap+1)
        for group in groups:
            cost = group[1-j]
            for k in range(cap, cost-1, -1):
                dp[k] = max(dp[k], group[j] + dp[k-cost])
        best.append(dp[cap])
    return best


def bounds(keys):
    """Fixed-sample maxima over all deterministic single outputs for each key."""
    groups = defaultdict(lambda: [0, 0])
    totals = [0, 0]
    for key, y in keys:
        groups[key][y] += 1
        totals[y] += 1
    a, b = totals
    mixed = [(u, v) for u, v in groups.values() if u and v]
    # The balanced oracle may choose a different label from the frequency oracle.
    # (1/2) sum_g max(n_g0/a, n_g1/b), computed with exact integer arithmetic.
    bal = sum(max(u*b, v*a) for u, v in groups.values()) if a*b else None
    return dict(n=a+b, by_label=totals, signatures=len(groups),
                mixed_signatures=len(mixed), pure_signatures=len(groups)-len(mixed),
                mixed_by_label=[sum(x[y] for x in mixed) for y in (0, 1)],
                mixed_cases=sum(u+v for u, v in mixed),
                opposite_pairs_total=a*b, opposite_pairs_matching=sum(u*v for u, v in mixed),
                matching_pairs=sum((u+v)*(u+v-1)//2 for u, v in groups.values()),
                empty_prefix=sum(groups.get((), ())), largest=max(map(sum, groups.values()), default=0),
                ties=sum(u == v for u, v in mixed),
                majority_count=max(totals), max_correct=sum(max(x) for x in groups.values()),
                min_errors=sum(min(x) for x in mixed),
                separate_max_correct_at_5pct=per_label_bounds(groups.values(), totals),
                allowed_errors_by_true_label=[a//20, b//20],
                required_correct_at_80pct=[(4*a+4)//5, (4*b+4)//5],
                max_balanced_fraction=[bal, 2*a*b] if a*b else None)


def measure(data, seconds):
    grouped, strict = [], []
    missing_start = repeated_start = early_stop = right_short = 0
    for events, y in data:
        first = events[0][0]
        key, stopped = prefix(events, seconds)
        grouped.append((key, y))
        start_seen = bool(key) and START in key[0] and any(
            t == first and name == START for t, name in events)
        seen_twice = sum(g.count(START) for g in key) > 1
        ended = events[-1][0] < first+seconds
        missing_start += not start_seen
        repeated_start += seen_twice
        early_stop += stopped
        right_short += ended
        # Sensitivity analysis only. The presence of a later record is unavailable
        # to a live observer and never enters a signature or the all-case selection.
        if start_seen and not (seen_twice or stopped or ended):
            strict.append((key, y))
    return dict(all_cases=bounds(grouped), strict_cases=bounds(strict),
                exclusion_counts_overlap=dict(no_visible_initial_creation=missing_start,
                                              multiple_visible_creations=repeated_start,
                                              stopped_before_cut=early_stop,
                                              no_record_at_or_after_cut=right_short))


def audit(data):
    durations = [e[-1][0]-e[0][0] for e, _ in data]
    starts, ends = (Counter(sum(x == name for _, x in e) for e, _ in data)
                    for name in (START, END))
    return dict(n=len(data), span_seconds=[min(durations), median(durations), max(durations)],
                cases_with_tied_seconds=sum(len(set(t for t, _ in e)) < len(e) for e, _ in data),
                missing_creation=starts[0], multiple_creations=len(data)-starts[0]-starts[1],
                missing_termination=ends[0], multiple_terminations=len(data)-ends[0]-ends[1],
                horizons={str(s): measure(data, s) for s in HORIZONS})


def report():
    data, schema = collect(public_rows())
    _, late, partition = split(data)
    return dict(source=URL, sha256=SHA, schema=FIELDS, schema_counts=schema,
                by_label_order=['False', 'True'], split=partition, whole=audit(data),
                late=audit(late), allowed_names=sorted(INPUT), stopping_names=sorted(STOP),
                scope='Case-level labels in a merged archive. Publication counts differ. '
                      'Task phase, autonomy, actual delivery and true start/end are unobserved.')


if __name__ == '__main__':
    dest = Path(__file__).with_suffix('.json')
    out = report()
    if sys.argv[1:] == ['--write']:
        with dest.open('x', encoding='utf8', newline='\n') as f:
            json.dump(out, f, sort_keys=True, indent=2)
            f.write('\n')
    elif sys.argv[1:] or out != json.loads(dest.read_bytes()):
        raise ValueError('usage or changed aggregate')
    print(out['schema_counts'], out['split'])
