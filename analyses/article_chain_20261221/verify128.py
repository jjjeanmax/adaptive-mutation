"""Stand-alone audit of the published 128 journal pair. No experiment imports."""
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from itertools import product, zip_longest
import json
from pathlib import Path
import sys

FULL = tuple(range(6))
MECHANISMS = frozenset(range(1, 6))
SLOTS = (('a', 1), ('a', 2), ('b', 1), ('b', 2))
SIZES = (1, 256)
CHANNELS = (0, 1, 2)
LIMIT = 250_000_000
PUBLIC = set('key receiver docs columns kind t views'.split())
PRIVATE = set('key n cache handler owner receiver start end count digest rep'.split())
READ = ('k', 'body')
MAPPING = {READ: MECHANISMS, READ+('k', 'k'): {1, 3}, READ+READ: {2}}
KINDS = {'integer': {1}, 'bit': {2, 3}, 'text': {4}, 'blob': {5}}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def fields(pairs):
    record = dict(pairs)
    check(len(record) == len(pairs), 'duplicate JSON key')
    return record


def parse(raw):
    row = json.loads(raw.decode('utf-8'), object_pairs_hook=fields)
    check(type(row) is list and len(row) == len(SLOTS), 'four operations expected')
    return row


def integers(values):
    return type(values) is list and all(type(v) is int for v in values)


@lru_cache(maxsize=30)
def digest(size, handler, channel):
    # Independently construct each normalized table row without the producer.
    results = []
    for i in range(size):
        k = f'K{i:04d}'
        if handler == 1:
            value = len(k)
        elif handler == 2:
            value = 1
        elif handler == 3:
            value = int(i == 0)
        elif handler == 4:
            value = 'from_a_to_b'
        else:
            value = ''.join(f'{(7 + 17*i + 31*j) % 251:02x}' for j in range(16))
        results.append([k, value, channel])
    return sha256(json.dumps(results, separators=(',', ':')).encode('ascii')).hexdigest()


def reconstructed(row):
    """Derive all nine views using only the captured public inputs."""
    docs, target = row['docs'], row['receiver']
    check(type(docs) is list and len(docs) == 2 and
          all(integers(x) and len(x) == 2 and x[0] < x[1] and
              set(x) <= set(CHANNELS) for x in docs), 'recipient lists')
    common = set(docs[0]).intersection(docs[1])
    check(len(common) == 1, 'recipient intersection')
    check(type(target) is int and target in CHANNELS, 'recipient')
    check(type(row['columns']) is list and all(type(k) is str for k in row['columns'])
          and tuple(row['columns']) in MAPPING and type(row['kind']) is str
          and row['kind'] in KINDS, 'observation')
    by_columns = MAPPING[tuple(row['columns'])]
    by_kind = KINDS[row['kind']]
    both = by_columns.intersection(by_kind)
    check(both, 'impossible evidence')
    views = row['views']
    check(type(views) is list and len(views) == 9 and all(integers(s) for s in views), 'view types')
    if row['t'][3] - row['t'][0] >= LIMIT:
        expected = [FULL] * 9
    else:
        ordinary = target in common
        expected = [({0} if ordinary else option)
                    for option in (both, by_columns, by_kind, MECHANISMS)]
        expected.extend((both.union({0}), FULL, both if ordinary else {0}, FULL, FULL))
    for j, (actual, possible) in enumerate(zip(views, expected, strict=True)):
        check(actual == sorted(possible), f'view {j} mismatch')
    return common.pop()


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
    with (folder/'handoff128.jsonl').open('rb') as observations, (folder/'truth128.jsonl').open('rb') as reference:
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
