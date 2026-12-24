"""Audit only pseudonymous metadata. No label, activity or wall-clock inference."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import file_digest
from itertools import combinations
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
DIGEST = '9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b'


def require(ok, label):
    if not ok:
        raise ValueError(label)


def stamp(s):
    require(len(s) == 24 and s.endswith('Z'), 'time precision')
    t = datetime.fromisoformat(s)
    return ((t.toordinal()*24+t.hour)*3600+t.minute*60+t.second)*1000+t.microsecond//1000


def features(item):
    size, error = item['result_chars'], item.get('is_error')
    require(type(size) is int and size >= 0 and (error is None or type(error) is bool),
            'result metadata')
    return size, error


def sessions(path):
    groups = defaultdict(lambda: (defaultdict(list), defaultdict(list)))
    with path.open('rb') as f:
        require(file_digest(f, 'sha256').hexdigest() == DIGEST, 'archive digest')
    with gzip.open(path, 'rb') as rows:
        for record in rows:
            x = json.loads(record)
            batch, check = groups[x['provider'], x['user'], x['session_id']]
            for e in x['timing_events']:
                kind = e['event_type']
                if kind in ('tool_call', 'tool_result'):
                    item = None if kind == 'tool_call' else features(e)
                    batch[stamp(e['timestamp'])].append((e['tool_call_id'], item))
            for tool in x['tools']:
                if tool.get('result_at'):
                    key = tool['tool_call_id'], stamp(tool['emitted_at']), stamp(tool['result_at'])
                    check[key].append(features(tool))
    return groups


def prefix(batches):
    """Emit after closing the current millisecond. No archive index is visible here."""
    starts, seen = {}, set()
    for now, frame in batches:
        new = Counter(k for k, item in frame if item is None)
        replies = Counter(k for k, item in frame if item is not None)
        for k, item in frame:
            if item is None:
                continue
            if k not in starts:
                status = 'no_prior_start'
            elif starts[k] is None:
                status = 'reused'
            elif k in seen:
                status = 'prior_reply'
            elif replies[k] > 1:
                status = 'simultaneous_duplicates'
            elif new[k]:
                status = 'simultaneous_start'
            else:
                status = 'candidate'
            yield now, k, item, starts.get(k), status
        for key, n in new.items():
            starts[key] = now if n == 1 and key not in starts else None
        seen.update(replies)


def pairs(items):
    return sum(n*(n-1)//2 for n in Counter(items).values())


def compare(rows):
    """Interchange the keys on two distinct replies. Both references are kept fixed."""
    require(len(rows) == len({k for k, _, _ in rows}) >= 2, 'distinct calls required')
    source = {k:reference for k, _, reference in rows}
    sizes = Counter(source.values())
    counts = Counter(groups=1, eligible_in_groups=len(rows),
                     singleton_features=sum(n == 1 for n in sizes.values()))
    for (a, x, _), (b, y, _) in combinations(rows, 2):
        counts['pairs'] += 1
        counts['original_mismatch'] += x != source[a] or y != source[b]
        counts['size'] += x[0] != source[b][0] or y[0] != source[a][0]
        counts['error'] += x[1] != source[b][1] or y[1] != source[a][1]
        different = x != source[b] or y != source[a]
        counts['detected' if different else 'indistinguishable'] += 1
        counts['both_error_known'] += x[1] is not None and y[1] is not None
        counts['missing_error_as_only_difference'] += (x[0] == y[0] and x[1] != y[1]
                                                        and None in (x[1], y[1]))
    total = len(rows)*(len(rows)-1)//2
    require(counts['pairs'] == total and counts['original_mismatch'] == 0
            and counts['indistinguishable'] == pairs(source.values())
            and counts['detected'] == total - pairs(source.values())
            and counts['size'] == total - pairs(x[0] for x in source.values())
            and counts['error'] == total - pairs(x[1] for x in source.values()), 'pair accounting')
    return counts


def audit(frame, index):
    count = Counter(sessions=1)
    groups = defaultdict(list)
    # This full-session census is used only for the retrospective comparison.
    census = Counter((k, v is None) for batch in frame.values() for k, v in batch)
    for now, k, item, start, status in prefix(sorted(frame.items())):
        count['results'] += 1
        count[status] += 1
        if status != 'candidate':
            continue
        if census[k, True] != 1 or census[k, False] != 1:
            count['subsequent_repeat'] += 1
            continue
        tools = index.get((k, start, now), [])
        if len(tools) != 1:
            count['no_unique_tool_row'] += 1
            continue
        other, = tools
        if item != other:
            count['feature_mismatch'] += 1
            count['size_mismatch'] += item[0] != other[0]
            count['flag_mismatch'] += item[1] != other[1]
            continue
        count['eligible'] += 1
        groups[now].append((k, item, other))
    for group in groups.values():
        if len(group) > 1:
            count.update(compare(group))
    count['sessions_with_pairs'] = int(count['groups'] > 0)
    return count


def run(path):
    result = defaultdict(Counter)
    for (provider, _, _), (frame, index) in sessions(path).items():
        totals = audit(frame, index)
        result[provider].update(totals)
        result['total'].update(totals)
    r = result['total']
    require(r['results'] == 431818 and r['sessions'] == 4265 and
            r['candidate'] == r['eligible'] + r['feature_mismatch'] +
            r['no_unique_tool_row'] + r['subsequent_repeat'], 'census')
    return result


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('archive', type=Path)
    args.add_argument('--verify', action='store_true')
    ns = args.parse_args()
    result = run(ns.archive)
    if ns.verify:
        require(dict(result) == json.loads((HERE/'counts.json').read_bytes()), 'aggregates')
    print(json.dumps(result, indent=2, sort_keys=True))
