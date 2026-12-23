"""Independent interval-based recount for TraceLab v0.0.1. No per-session output.

Input: University of Washington, SyFI TraceLab, CC BY 4.0
https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.1
Usage: python independent.py syfi_coding_trace.jsonl.gz
"""
import bisect
import gzip
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from heapq import heappop, heappush


EXPECTED = '9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b'
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
DELAY = 250_000  # microseconds
METHODS = ('first', 'last', 'all', 'previous_round')
OUTCOMES = ('correct', 'wrong', 'multiple_with', 'multiple_without', 'empty')


def instant(value):
    if not value:
        return None
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError('timestamp without time zone')
    diff = stamp - EPOCH
    return (diff.days * 86400 + diff.seconds) * 1_000_000 + diff.microseconds


def load(stream):
    # Keep only pseudonyms, time, event kind and round numbers, never payloads.
    groups = {}
    retrospective = {}
    metadata = defaultdict(Counter)
    for line in stream:
        record = json.loads(line)
        provider = record['provider']
        if provider not in ('claude', 'codex'):
            raise ValueError('unexpected provider')
        lookup = record['trace_key']
        session = record['session_id']
        count = metadata[provider]
        count['rows'] += 1
        count['key_contains_session'] += bool(session) and str(session) in lookup
        count['key_contains_round_id'] += bool(record['round_id']) and str(record['round_id']) in lookup
        count['key_missing'] += not lookup
        count['session_missing'] += not session
        count['user_missing'] += not record['user']
        calls, replies, tools = [], [], []
        for event in record['timing_events']:
            kind = event['event_type']
            if kind not in ('tool_call', 'tool_result'):
                continue
            bucket = calls if kind == 'tool_call' else replies
            bucket.append((instant(event.get('timestamp')), event.get('tool_call_id'),
                           record['round_index']))
        for tool in record['tools']:
            tools.append((tool.get('tool_call_id'), instant(tool.get('emitted_at')),
                          instant(tool.get('result_at'))))
        for collection, token in ((groups, lookup), (retrospective, session)):
            key = provider, record['user'], token
            if key not in collection:
                collection[key] = (set(), [], [], [])
            ids, begins, ends, reference = collection[key]
            ids.add(session)
            begins.extend(calls)
            ends.extend(replies)
            reference.extend(tools)
    return groups, retrospective, metadata


def audit(calls, replies, tools, stats):
    stats['call_events'] += len(calls)
    stats['result_events'] += len(replies)
    stats['tools'] += len(tools)
    stats['tools_no_id'] += sum(not key for key, _, _ in tools)
    multiplicities = []
    for side, events, index in (('call', calls, 1), ('result', replies, 2)):
        source = Counter((k, t) for t, k, _ in events if k and t is not None)
        reference = Counter((x[0], x[index]) for x in tools if x[0] and x[index] is not None)
        stats[side + '_unmatched_events'] += (source - reference).total()
        stats[side + '_unmatched_tools'] += (reference - source).total()
        stats[side + '_no_id'] += sum(not key for _, key, _ in events)
        stats[side + '_no_time'] += sum(t is None for t, _, _ in events)
        stats[side + '_tools_no_time'] += sum(x[index] is None for x in tools)
        counts = Counter(k for _, k, _ in events if k)
        stats[side + '_repeated_keys'] += sum(n > 1 for n in counts.values())
        multiplicities.append(counts)
    nc, nr = multiplicities
    keys = nc.keys() | nr.keys()
    stats['keys'] += len(keys)
    stats['repeated_keys'] += sum(nc[k] > 1 or nr[k] > 1 for k in keys)
    stats['call_only_keys'] += len(nc.keys() - nr.keys())
    stats['result_only_keys'] += len(nr.keys() - nc.keys())
    stats['one_to_one_keys'] += sum(nc[k] == nr[k] == 1 for k in keys)
    return {k for k in keys if nc[k] == nr[k] == 1}


def choices(pool, target, previous):
    """Pool entries are distinct start events, including repetitions of an ID."""
    events = pool.values()
    if not events:
        return ('empty',) * 4
    earliest = min(t for t, _, _ in events)
    latest = max(t for t, _, _ in events)
    counts = [0, 0, len(pool), 0]
    included = [False] * 4
    for t, key, turn in events:
        counts[0] += t == earliest
        counts[1] += t == latest
        counts[3] += turn == previous
        if key == target:
            included = [t == earliest, t == latest, True, turn == previous]
    return tuple('empty' if n == 0 else
                 ('correct' if hit else 'wrong') if n == 1 else
                 ('multiple_with' if hit else 'multiple_without')
                 for n, hit in zip(counts, included))


def intervals(calls, replies, valid, stats):
    # Each call defines a left-open, right-closed interval (start, receipt+delay].
    # Resolve its right boundary by searching strictly after its own start.
    # This is equivalent to processing only closures strictly before each cut.
    stops = defaultdict(list)
    for end, key, _ in replies:
        if key and end is not None:
            stops[key].append(end)
    for seq in stops.values():
        seq.sort()
    begins = sorted((x for x in calls if x[0] is not None and x[1]), key=lambda x: x[0])
    answers = sorted((x for x in replies if x[0] is not None), key=lambda x: x[0])
    first = {k: t for t, k, _ in reversed(begins)}
    pos = 0
    active = ({}, {})
    deadlines = ([], [])
    for when, key, turn in answers:
        while pos < len(begins) and begins[pos][0] < when:
            start, token, _ = begins[pos]
            ends = stops.get(token, ())
            j = bisect.bisect_right(ends, start)
            for idx, delay in enumerate((0, DELAY)):
                active[idx][pos] = begins[pos]
                if j < len(ends):
                    heappush(deadlines[idx], (ends[j] + delay, pos))
            pos += 1
        for queue, pool in zip(deadlines, active):
            while queue and queue[0][0] < when:
                del pool[heappop(queue)[1]]
        if not active[0]:
            stats['results_no_open_call'] += 1
        if key not in first or first[key] >= when:
            stats['results_no_prior_matching_call'] += 1
        if key not in valid:
            continue
        if key not in first or first[key] >= when:
            stats['one_to_one_nonpreceding'] += 1
            if first.get(key) == when:
                stats['one_to_one_ties'] += 1
            continue
        stats['eligible'] += 1
        risk = len(active[0]) >= 2
        stats['risk_at_0'] += risk
        stats['risk_at_250'] += len(active[1]) >= 2
        if first[key] < when - DELAY:
            stats['observed_interval_over_250ms'] += 1
        yield risk, choices(active[0], key, turn - 1), choices(active[1], key, turn - 1)


def summarize(series):
    out = {}
    for method in METHODS:
        pairs = series[method]
        before = Counter()
        after = Counter()
        gains = losses = 0
        for (old, new), n in pairs.items():
            before[old] += n
            after[new] += n
            gains += n * (old != 'correct' and new == 'correct')
            losses += n * (old == 'correct' and new != 'correct')
        result = {str(d): {k: counts[k] for k in OUTCOMES}
                  for d, counts in ((0, before), (250, after))}
        result['gain'] = gains
        result['loss'] = losses
        result['exclusion_delta_nonempty'] = sum(after[x] - before[x]
            for x in ('wrong', 'multiple_without'))
        result['exclusion_delta_including_empty'] = (
            result['exclusion_delta_nonempty'] + after['empty'] - before['empty'])
        assert after['correct'] - before['correct'] == gains - losses
        out[method] = result
    return out


def recount(sessions, metadata):
    stats = defaultdict(Counter)
    histories = defaultdict(lambda: defaultdict(Counter))
    for provider, counters in metadata.items():
        stats[provider].update(counters)
    for (provider, _, _), (ids, calls, replies, tools) in sessions.items():
        counts = stats[provider]
        counts['sessions'] += 1
        counts['mixed_sessions'] += len(ids) != 1
        valid = audit(calls, replies, tools, counts)
        for risk, pre, post in intervals(calls, replies, valid, counts):
            for method, a, b in zip(METHODS, pre, post):
                histories[provider, 'eligible'][method][a, b] += 1
                if risk:
                    histories[provider, 'risk_at_0'][method][a, b] += 1
    for provider in list(stats):
        stats['total'].update(stats[provider])
        for sample in ('eligible', 'risk_at_0'):
            for rule in METHODS:
                histories['total', sample][rule].update(histories[provider, sample][rule])
    result = {}
    for provider in stats:
        result[provider] = {'audit': stats[provider]}
        for sample in ('eligible', 'risk_at_0'):
            summary = summarize(histories[provider, sample])
            for row in summary.values():
                for delay in ('0', '250'):
                    assert sum(row[delay].values()) == stats[provider][sample]
            result[provider][sample] = summary
    return result


def main(path):
    with open(path, 'rb') as raw:
        if hashlib.file_digest(raw, 'sha256').hexdigest() != EXPECTED:
            raise ValueError('unrecognized source archive')
    with gzip.open(path, 'rb') as stream:
        primary, alternative, metadata = load(stream)
    result = {'planned_trace_key': recount(primary, metadata)}
    del primary
    result['retrospective_session_id'] = recount(alternative, metadata)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1])
