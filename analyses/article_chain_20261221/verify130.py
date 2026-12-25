"""Audit both 130 journals without importing the collector or phase estimator."""
from collections import Counter
import gzip
from hashlib import sha256
from itertools import product, zip_longest
import json
from pathlib import Path
import re
import sys

from verify128 import CHANNELS, FULL, LIMIT, MECHANISMS, SIZES, SLOTS, digest


SEEN = set('key version registered exec_version exec_owner exec_at receiver mask kind full shape t'.split())
TRUTH = set('key version owner receiver handler n cache rep start end control_start '
            'control_end first digest control_digest'.split())
INTS = TRUTH - {'key', 'version', 'digest', 'control_digest'}
KINDS = {1: {1}, 2: {2, 3}, 3: {4}, 4: {5}}
FIELDS = {0: {4}, 1: {1, 3}, 2: {2, 5}, 3: MECHANISMS}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def fields(pairs):
    record = dict(pairs)
    check(len(record) == len(pairs), 'duplicate JSON key')
    return record


def parse(raw):
    rows = json.loads(raw.decode('utf-8'), object_pairs_hook=fields)
    check(type(rows) is list and len(rows) == 4, 'expected a four-operation session')
    return rows


def token(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{16}', value)


def integers(values):
    return type(values) is list and all(type(x) is int for x in values)


def views(row):
    """Reconstruct solely from observations, with no reference data."""
    t = row['t']
    if t[-1] - t[2] >= LIMIT:
        return list(FULL), list(FULL)
    if row['receiver'] == row['registered']:
        return [0], [0]
    shape = KINDS[row['kind']]
    return sorted(shape & FIELDS[row['mask']]), sorted(shape)


def inspect(row, ref, slot, *, local=False):
    check(type(row) is dict and set(row) == SEEN, 'observation schema')
    check(type(ref) is dict and set(ref) == TRUTH, 'reference schema')
    for item in (row, ref):
        key = item['key']
        check(type(key) is list and len(key) == 4 and type(key[2]) is int
              and tuple(key[1:3]) == slot and token(key[0]) and token(key[3]), 'call scope')
    check(row['key'] == ref['key'], 'unpaired call')
    check(token(ref['version']) and row['exec_version'] == row['version'] == ref['version'],
          'document version')
    check(all(type(ref[k]) is int for k in INTS), 'reference types')
    check(all(type(row[k]) is int for k in ('registered', 'exec_owner', 'receiver', 'kind', 'mask')),
          'observation types')
    check(row['registered'] == row['exec_owner'] == ref['owner'] in CHANNELS
          and row['receiver'] == ref['receiver'] in CHANNELS, 'recipient assignment')
    n, h = ref['n'], ref['handler']
    check(n in SIZES and h in MECHANISMS and all(ref[k] in (0, 1) for k in ('cache', 'rep', 'first')),
          'design levels')
    check(h in KINDS.get(row['kind'], ()) and h in FIELDS.get(row['mask'], ())
          and (row['mask'] == 3) == bool(ref['cache']), 'first-row evidence')
    check(ref['digest'] == ref['control_digest'] == digest(n, h, ref['receiver']), 'output tables')
    t = row['t']
    check(integers(t) and len(t) == 7 and 0 <= t[0] and t == sorted(t)
          and type(row['exec_at']) is int and t[1] < t[2] == ref['start']
          and (t[0] <= row['exec_at'] <= t[1] if local else t[1] <= row['exec_at'] < t[2])
          and t[3] < ref['end'], 'observation clock')
    check(0 <= ref['control_start'] < ref['control_end'], 'control clock')
    if ref['first']:
        check(ref['end'] <= ref['control_start'], 'control before experiment ended')
    else:
        check(ref['control_end'] <= ref['start'], 'experiment before control ended')
    for name, expected in zip(('full', 'shape'), views(row), strict=True):
        check(integers(row[name]) and row[name] == expected, f'{name} mismatch')
    return 0 if ref['owner'] == ref['receiver'] else h


def audit(folder, *, inspect_record=inspect):
    sessions, calls, versions = set(), set(), set()
    balance, counts, totals = Counter(), Counter(), Counter()
    stamps = [sha256(), sha256()]
    with gzip.open(folder / 'seen.jsonl.gz') as observations, gzip.open(folder / 'truth.jsonl.gz') as refs:
        for index, pair in enumerate(zip_longest(observations, refs), 1):
            try:
                check(None not in pair, 'unequal journal lengths')
                for stamp, raw in zip(stamps, pair, strict=True):
                    stamp.update(raw)
                seen, truth = map(parse, pair)
                labels = []
                for row, ref, slot in zip(seen, truth, SLOTS, strict=True):
                    q = inspect_record(row, ref, slot)
                    labels.append(q)
                    call, version = row['key'][3], row['version']
                    check(call not in calls and version not in versions, 'reused call or version')
                    calls.add(call)
                    versions.add(version)
                    counts[ref['n'], ref['cache'], q] += 1
                    elapsed = row['t'][-1] - ref['start']
                    deadline = min(LIMIT, ref['end'] - ref['start'])
                    control = ref['control_end'] - ref['control_start']
                    totals['before_end_in_budget'] += elapsed < deadline
                    totals['expired'] += elapsed >= LIMIT
                    for name in ('full', 'shape'):
                        totals[name + '_timely'] += row[name] == [q] and elapsed < deadline
                    if row['full'] == [q]:
                        totals['paired_timely'] += elapsed < min(deadline, control)
                        totals['extra_5ms_timely'] += elapsed + 5_000_000 < deadline
                sid = seen[0]['key'][0]
                check(sid not in sessions and all(ref['key'][0] == sid for ref in truth), 'session')
                sessions.add(sid)
                design = {(ref['n'], ref['cache'], ref['rep'], ref['first']) for ref in truth}
                check(len(design) == 1, 'mixed design or order')
                n, cache, rep, first = design.pop()
                totals['experiment_first_sessions'] += first
                mask = tuple(int(q != 0) for q in labels)
                for j in (0, 2):
                    a, b = truth[j:j+2]
                    check(max(a['end'], a['control_end']) <= min(b['start'], b['control_start']),
                          'task execution order')
                    balance[n, cache, rep, mask, j, a['handler'], b['handler']] += 1
                    totals['transitions'] += labels[j] != labels[j+1]
                for a, b in zip(truth[:2], truth[2:], strict=True):
                    totals['overlap'] += max(a['start'], b['start']) < min(a['end'], b['end'])
                    totals['control_overlap'] += max(a['control_start'], b['control_start']) < min(
                        a['control_end'], b['control_end'])
            except (TypeError, ValueError, KeyError) as error:
                raise ValueError(f'line {index}: {error}') from error
    check(len(sessions) == 3200 and len(calls) == len(versions) == 12800, 'population')
    levels = product(SIZES, (0, 1), (0, 1), product((0, 1), repeat=4), (0, 2), MECHANISMS, MECHANISMS)
    check(balance == Counter(levels), 'repeat by mask by ordered handler pair')
    check(counts == Counter({(n, c, q): (320 if q else 1600)
                             for n, c, q in product(SIZES, (0, 1), FULL)}), 'phase balance')
    return dict(sessions=len(sessions), calls=len(calls), controls=len(calls), design_cells=len(balance),
                sha256_jsonl=[stamp.hexdigest() for stamp in stamps], **totals)


if __name__ == '__main__':
    check(len(sys.argv) == 2, 'expected journal directory')
    print(json.dumps(audit(Path(sys.argv[1])), sort_keys=True))
