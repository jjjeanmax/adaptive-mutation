"""Independent replay of pre-booking and observed changes. No producer imports."""
from collections import Counter
from hashlib import sha256
from itertools import product, zip_longest
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify128 as first
from verify128 import (CHANNELS, FULL, KINDS, LIMIT, MAPPING, MECHANISMS, PRIVATE, READ,
                       SIZES, SLOTS, check, digest, integers, parse)

PUBLIC = first.PUBLIC.union({'booked', 'arrived', 'reservations', 'changed'})


def reconstructed(row):
    """Derive nine responses solely from the observed message."""
    docs, target = row['docs'], row['receiver']
    check(type(docs) is list and len(docs) == 2 and
          all(integers(x) and len(x) == 2 and x[0] < x[1] and
              set(x) <= set(CHANNELS) for x in docs), 'recipient lists')
    common = set(docs[0]).intersection(docs[1])
    check(len(common) == 1, 'recipient intersection')
    check(type(target) is int and target in CHANNELS, 'recipient')
    owner = common.pop()
    flipped = target if owner != target else (target + 1) % 3
    reserved = row['reservations']
    check(integers(reserved) and reserved == [owner, flipped], 'booking channels')
    check(type(row['columns']) is list and all(type(k) is str for k in row['columns'])
          and tuple(row['columns']) in MAPPING and type(row['kind']) is str
          and row['kind'] in KINDS, 'observation')
    candidates = MAPPING[tuple(row['columns'])].intersection(KINDS[row['kind']])
    check(candidates, 'impossible evidence')
    refined = candidates.difference({2}) if row['changed'] is True else candidates
    check(refined, 'logical contradiction')
    views = row['views']
    check(type(views) is list and len(views) == 9 and all(integers(s) for s in views), 'view types')
    if row['t'][3] - row['t'][0] >= LIMIT:
        expected = [FULL] * 9
    else:
        normal, alternative = ({0}, candidates) if owner == target else (candidates, {0})
        improved, corrupt = ({0}, refined) if owner == target else (refined, {0})
        # The two single-channel errors and missing booking have no defensible singleton.
        expected = [normal, alternative, normal, FULL, FULL, alternative, FULL, improved, corrupt]
    for j, (actual, possible) in enumerate(zip(views, expected, strict=True)):
        check(actual == sorted(possible), f'view {j} mismatch')
    return owner


def inspect(row, truth, slot):
    check(type(row) is dict and set(row) == PUBLIC, 'public columns')
    check(type(truth) is dict and set(truth) == PRIVATE, 'reference columns')
    for item in (row, truth):
        key = item['key']
        check(type(key) is list and len(key) == 4 and type(key[2]) is int
              and tuple(key[1:3]) == slot and all(type(v) is str and v.strip() for v in (key[0], key[3])),
              'operation scope')
    check(row['key'] == truth['key'], 'paired identity')
    check(all(type(truth[v]) is int for v in PRIVATE-{'key', 'digest'}), 'reference types')
    n, cache, h = truth['n'], truth['cache'], truth['handler']
    check(n in SIZES and cache in (0, 1) and h in MECHANISMS, 'case')
    t = row['t']
    check(integers(t) and len(t) == 5 and 0 <= t[0] and t == sorted(t)
          and t[0] == truth['start'] and t[1] <= truth['end'], 'causal timestamps')
    expected_change = (h == 3) if n > 1 and h in (2, 3) else None
    check(row['changed'] is expected_change, 'logical result change')
    check(type(row['booked']) is int and type(row['arrived']) is int
          and 0 <= row['booked'] < row['arrived'] < t[0], 'late reservation')
    owner = reconstructed(row)
    check(owner == truth['owner'] and row['receiver'] == truth['receiver'], 'recipient assignment')
    expected = READ
    if not cache and h <= 3:
        expected += (READ if h == 2 else ('k', 'k'))
    check(tuple(row['columns']) == expected and h in KINDS[row['kind']], 'evidence provenance')
    check(truth['count'] == n and truth['digest'] == digest(n, h, row['receiver']), 'output table')
    return 0 if owner == row['receiver'] else h


def audit(folder):
    sessions, calls = set(), set()
    balance, counts, totals = Counter(), Counter(), Counter()
    fingerprints = [sha256(), sha256()]
    with (folder/'handoff128b.jsonl').open('rb') as observations, (folder/'truth128b.jsonl').open('rb') as reference:
        for index, pair in enumerate(zip_longest(observations, reference), 1):
            try:
                check(None not in pair, 'unequal journal lengths')
                for stamp, raw in zip(fingerprints, pair, strict=True):
                    stamp.update(raw.replace(b'\r\n', b'\n'))
                public, private = map(parse, pair)
                labels = []
                for item, truth, slot in zip(public, private, SLOTS, strict=True):
                    phase = inspect(item, truth, slot)
                    labels.append(phase)
                    call = item['key'][3]
                    check(call not in calls, 'reused call')
                    calls.add(call)
                    counts[truth['n'], truth['cache'], phase] += 1
                    start, event, _, issued, delivered = item['t']
                    end = truth['end']
                    totals['early'] += event < end
                    totals['issued_expired'] += issued-start >= LIMIT
                    totals['before_end'] += delivered < end
                    totals['early_and_in_budget'] += delivered < min(end, start+LIMIT)
                session = public[0]['key'][0]
                check(session not in sessions and all(x['key'][0] == session for x in private),
                      'session')
                sessions.add(session)
                n, cache, rep = private[0]['n'], private[0]['cache'], private[0]['rep']
                check(rep in (0, 1) and all((r['n'], r['cache'], r['rep']) == (n, cache, rep)
                                            for r in private), 'mixed design')
                mask = tuple(int(q != 0) for q in labels)
                for j in (0, 2):
                    a, b = private[j:j+2]
                    check(a['end'] <= b['start'], 'task execution order')
                    balance[n, cache, rep, mask, j, a['handler'], b['handler']] += 1
                    totals['transitions'] += labels[j] != labels[j+1]
                for x, y in zip(private[:2], private[2:], strict=True):
                    totals['overlap'] += max(x['start'], y['start']) < min(x['end'], y['end'])
            except (TypeError, ValueError, KeyError) as error:
                raise ValueError(f'line {index}: {error}') from error
    check(len(sessions) == 3200 and len(calls) == 12800, 'population')
    expected = product(SIZES, (0, 1), (0, 1), product((0, 1), repeat=4), (0, 2), MECHANISMS, MECHANISMS)
    check(balance == Counter(expected), 'repeat by mask by ordered handler pair')
    check(counts == Counter({(n, c, q): (320 if q else 1600)
                             for n, c, q in product(SIZES, (0, 1), FULL)}), 'phase balance')
    return dict(sessions=len(sessions), calls=len(calls), views=len(calls)*9,
                design_cells=len(balance), **totals,
                sha256_lf=[stamp.hexdigest() for stamp in fingerprints])


if __name__ == '__main__':
    check(len(sys.argv) <= 2, 'expected optional journal directory')
    directory = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parent
    print(json.dumps(audit(directory), sort_keys=True))
