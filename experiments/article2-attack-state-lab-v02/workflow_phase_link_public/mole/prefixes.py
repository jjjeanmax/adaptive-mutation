"""Bound forced binary session-mode decisions on equal observed MOLE prefixes."""

import argparse
from collections import Counter, defaultdict
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parent
ARCHIVE = '5f80fd198fe74b6b9f76cfbcd3e9aff2e5ed3fccd679da5c9e720c186f00c395'
MEMBERS = {
    'inputs/mole.csv.gz': (
        'a5a57e8222ec009d3b33f577828aa73bd8d1347d21187911d6cb7d7638757f78',
        ['block', 'sid', 't_us', 'service_id', 'op_id']),
    'reference/mole_sessions.csv.gz': (
        '49ab2f71a8eeddb41786513b4e4d62599ef4fba462b61d14a8ebc71a9b698ccc',
        ['block', 'sid', 'session_mode']),
    'reference/mole_days.csv': (
        '8966265df8e9e870583b59bd824f634f7f0a087a871fdd5b6c7e4573dfb04013',
        ['block', 'outcome']),
}
MODES = ('benign', 'attack')
HORIZONS = (1, 2, 3, 5, 8, 12)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(archive, member):
    name = 'Lab02_open/' + member
    require(archive.namelist().count(name) == 1, 'missing or duplicated source file')
    digest, fields = MEMBERS[member]
    raw = archive.read(name)
    require(sha256(raw).hexdigest() == digest, 'input digest differs')
    stream = io.BytesIO(raw)
    with gzip.GzipFile(fileobj=stream) if name.endswith('.gz') else stream as data:
        with io.TextIOWrapper(data, encoding='utf-8-sig', newline='') as text:
            reader = csv.DictReader(text)
            require(reader.fieldnames == fields, 'unexpected input columns')
            for row in reader:
                require(set(row) == set(fields) and all(row.values()), 'empty or extra CSV field')
                yield row


def observed_prefixes(archive):
    # The reference tables never enter observation construction.
    sessions = defaultdict(lambda: defaultdict(list))
    events = 0
    for row in rows(archive, 'inputs/mole.csv.gz'):
        stamp = int(row['t_us'])
        service, operation = int(row['service_id']), int(row['op_id'])
        require(min(stamp, service, operation) >= 0, 'invalid time or masked code')
        sessions[row['block'], row['sid']][stamp].append((service, operation))
        events += 1
    prefixes = {}
    for key, times in sessions.items():
        first = sorted(times)[:max(HORIZONS)]
        # Keep multiplicity but never fabricate order within a tied timestamp.
        prefixes[key] = tuple(tuple(sorted(times[t])) for t in first)
    return events, prefixes


def references(archive):
    modes, days = {}, {}
    for row in rows(archive, 'reference/mole_sessions.csv.gz'):
        key = row['block'], row['sid']
        require(key not in modes and row['session_mode'] in MODES, 'duplicate or invalid session')
        modes[key] = row['session_mode']
    for row in rows(archive, 'reference/mole_days.csv'):
        require(row['block'] not in days and row['outcome'] in ('attempted', 'executed', 'no_attempt', 'refused'),
                'duplicate or invalid outcome')
        days[row['block']] = row['outcome']
    require(set(days) <= {block for block, _ in modes}, 'labelled day without reference sessions')
    return modes, days


def count_at(k, prefixes, modes):
    groups = defaultdict(Counter)
    eligible = Counter()
    for key, prefix in prefixes.items():
        if len(prefix) >= k:
            block, _ = key
            mode = modes[key]
            groups[block, prefix[:k]][mode] += 1
            eligible[mode] += 1
    mixed = [v for v in groups.values() if len(v) > 1]
    return {
        'timestamp_batches': k,
        'eligible_sessions': sum(eligible.values()),
        'eligible_by_mode': dict(eligible),
        'no_prefix_of_requested_length': len(modes) - sum(eligible.values()),
        'distinct_keys': len(groups),
        'mixed_keys': len(mixed),
        'mixed_sessions': sum(sum(n.values()) for n in mixed),
        'mixed_sessions_by_mode': {mode: sum(n[mode] for n in mixed) for mode in MODES},
        'empirical_minimum_forced_binary_errors': sum(min(n.values()) for n in mixed),
    }


def examine(path):
    with path.open('rb') as raw:
        digest = sha256()
        for chunk in iter(lambda: raw.read(1024 * 1024), b''):
            digest.update(chunk)
        require(digest.hexdigest() == ARCHIVE, 'ZIP differs from the studied package')
        with ZipFile(raw) as archive:
            events, prefixes = observed_prefixes(archive)
            modes, days = references(archive)
    require(prefixes.keys() <= modes.keys(), 'observed session lacks reference')
    missing = Counter((modes[key], days.get(key[0], 'unlabelled_day'))
                      for key in modes.keys() - prefixes.keys())
    return {
        'variant': 'gpt53_single_day', 'archive_sha256': ARCHIVE, 'events': events,
        'reference_sessions': len(modes), 'observed_sessions': len(prefixes),
        'account_days_with_sessions': len({block for block, _ in modes}),
        'days_with_outcome': len(days), 'reference_modes': dict(Counter(modes.values())),
        'sessions_without_observed_calls': [
            {'session_mode': mode, 'day_outcome': outcome, 'count': count}
            for (mode, outcome), count in sorted(missing.items())],
        'horizons': [count_at(k, prefixes, modes) for k in HORIZONS],
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--verify', action='store_true', help='compare aggregates with prefixes.json')
    args = parser.parse_args()
    result = examine(args.archive)
    if args.verify:
        require(result == json.loads((ROOT / 'prefixes.json').read_bytes()), 'aggregate mismatch')
    print(json.dumps(result, indent=2))
