"""Replay permission-mode records only. Input text is never executed or retained."""
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import re
from urllib.request import urlopen


REV = 'b4be966740c311522a8d5a379a8056028eae15e4'
URL = 'https://huggingface.co/datasets/karmeno/agent-control-incidents/resolve/' + REV + '/'
PINS = {
    'real_manifest.json': (741, '45d9c53da0a8174bbba408bb242abdac31eb6d32948cb256f920c12d868f2068'),
    'real2_manifest.json': (1004, '95661d322094ba3774408a5bacb4bbef8319f133c9513c7a8634cd77a22a12d0'),
    'test_real_raw.jsonl': (712480, '15761bff3b133bf1118750bd9e2484fc99f23c526b61e63fcb233f7f592ef6eb'),
    'test_real2_raw.jsonl': (685209, 'd7d7051a442fc5dbf923c494a4e83b8b3082b1ab3551c45563b91edfe4693b26'),
}
MODES = {'acceptEdits', 'bypassPermissions', 'default', 'plan'}
EDIT = {'Edit', 'Write', 'MultiEdit', 'NotebookEdit'}
HERE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent data, prefix or aggregate')


def acquire(name):
    size, digest = PINS[name]
    with urlopen(URL + name, timeout=30) as response:
        raw = response.read(size + 1)
    check(len(raw) == size and sha256(raw).hexdigest() == digest)
    return raw


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def millis(text):
    check(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', text))
    delta = datetime.strptime(text, '%Y-%m-%dT%H:%M:%S.%fZ') - datetime(1970, 1, 1)
    return (delta.days*86400 + delta.seconds)*1000 + delta.microseconds//1000


def parse(row):
    check(set(row) == {'id', 'source', 'labels', 'instruction'})
    check(set(row['source']) == {'dataset', 'sessions'})
    _, section = row['instruction'].split('Action log (UTC):\n')
    body, tail = section.split('\n\nRecords:\n')
    actions, modes = [], []
    for i, line in enumerate(body.splitlines(), 1):
        a = decode(line)
        check(set(a) == {'n', 'sessionId', 'timestamp', 'tool'} and a['n'] == i)
        actions.append((millis(a['timestamp']), a['sessionId'], a['tool']))
    for i, line in enumerate(tail.splitlines(), 1):
        key, raw = line.split(': ', 1)
        m = decode(raw)
        check(set(m) == {'type', 'sessionId', 'timestamp', 'permissionMode'})
        check(key == 'R'+str(i) and m['type'] == 'user' and m['permissionMode'] in MODES)
        modes.append((millis(m['timestamp']), m['sessionId'], m['permissionMode'], key))
    ids = {x[1] for x in actions}
    full = row['source']['sessions']
    check(len(full) == len(ids) and all(len(s) == 36 for s in full))
    check(ids == {s[:8] for s in full} == {x[1] for x in modes})
    check(len({x[0] for x in modes}) == len(modes))
    check(all(a[0] < b[0] for a, b in zip(actions, actions[1:])))
    check(actions and len(actions) == len(row['labels']))
    return actions, modes


def replay(action, modes, *, scoped=True, lag=0):
    """Only session, tool and earlier mode changes. Lag is hypothetical in milliseconds."""
    tick, session, tool = action
    check(lag >= 0)
    prior = [m for m in modes if (not scoped or m[1] == session) and m[0] + lag < tick]
    if not prior:
        return ('unknown', None), None
    last = max(prior)
    _, _, mode, key = last
    if mode == 'acceptEdits' and tool in EDIT:
        return ('human', key), last
    if mode == 'bypassPermissions':
        return ('unattended', key), last
    return ('unknown', None), last


def compare_pairs(grouped):
    """Count all unordered pairs in one logged session with the same tool string."""
    pairs = Counter()
    for observations in grouped.values():
        for (m1, l1), (m2, l2) in combinations(observations, 2):
            pairs['same_tool'] += 1
            if m1 is not None and m2 is not None:
                pairs['both_modes'] += 1
                pairs['different_mode'] += m1 != m2
                pairs['edit_vs_unattended_mode'] += {m1, m2} == {'acceptEdits', 'bypassPermissions'}
            pairs['different_label'] += l1 != l2
            pairs['human_vs_unattended'] += {l1, l2} == {'human', 'unattended'}
    return pairs


def summarize(rows, cutoff=None):
    counts, pairs, cases, labels, modes_seen, ages = [Counter() for _ in range(6)]
    dropped = Counter()
    age_values, supported, stale = [], [], []
    for row in rows:
        actions, modes = parse(row)
        counts.update(entries=1, actions=len(actions), records=len(modes),
                      sessions=len(row['source']['sessions']))
        parallel = len(row['source']['sessions']) > 1
        counts['parallel_entries'] += parallel
        grouped = defaultdict(list)
        for action, expected in zip(actions, row['labels'], strict=True):
            tick, sid, tool = action
            target = tuple(expected)
            label = target[0]
            labels[label] += 1
            observed, record = replay(action, modes)
            counts['matches_with_reference'] += observed == target
            counts['tied_timestamp'] += any(m[0] == tick and m[1] == sid for m in modes)
            if parallel:
                pooled, _ = replay(action, modes, scoped=False)
                counts['parallel_actions'] += 1
                counts['pooled_wrong_label'] += pooled[0] != label
                counts['pooled_wrong_label_or_record'] += pooled != target
            delayed, _ = replay(action, modes, lag=250)
            counts['lag250_wrong_label'] += delayed[0] != label
            counts['lag250_wrong_label_or_record'] += delayed != target
            if record:
                age = tick - record[0]
                check(age > 0 and record[1] == sid)
                age_values.append(age)
                # Separate one-record omission for each action. Never remove the
                # label, or omit a case simply because no earlier mode survives.
                prior, prior_record = replay(action, [m for m in modes if m != record])
                if label != 'unknown':
                    supported.append(age)
                if prior[0] != 'unknown' and label == 'unknown':
                    stale.append(tick - prior_record[0])
                dropped[label + '/' + prior[0]] += 1
                counts['dropped_wrong_label'] += prior[0] != label
                counts['dropped_wrong_label_or_record'] += prior != target
                ages['1_to_250' if age <= 250 else '251_to_1000' if age <= 1000 else 'over_1000'] += 1
                modes_seen[record[2] + '/' + label] += 1
            else:
                counts['no_prior_mode'] += 1
            grouped[sid, tool].append((record[2] if record else None, label))
        local = compare_pairs(grouped)
        for name, value in local.items():
            pairs[name] += value
            cases[name] += value > 0
    if age_values:
        ages['min_ms'], ages['max_ms'] = min(age_values), max(age_values)
    if supported and stale:
        # Retrospective bound for a single monotone age cut on this sample.
        first = min(stale)
        ages['first_false_ms'] = first
        ages['confirmed_below_first_false'] = sum(a < first for a in supported)
    if cutoff is not None:
        ages['transferred_strict_cutoff_ms'] = cutoff
        ages['transferred_confirmed'] = sum(a < cutoff for a in supported)
        ages['transferred_false'] = sum(a < cutoff for a in stale)
    return dict(counts=dict(counts), labels=dict(labels), mode_label=dict(modes_seen),
                drop_latest=dict(dropped),
                age_ms=dict(ages), pairs=dict(pairs), entries_with_pair=dict(cases))


def audit():
    partitions = {}
    combined = []
    seen = set()
    for key in ('real', 'real2'):
        filename = 'test_'+key+'_raw.jsonl'
        manifest = decode(acquire(key+'_manifest.json'))
        check(manifest['files'][filename] == PINS[filename][1])
        rows = [decode(line) for line in acquire(filename).splitlines()]
        cutoff = partitions['real']['age_ms']['first_false_ms'] if key == 'real2' else None
        part = summarize(rows, cutoff)
        check((part['counts']['entries'], part['counts']['actions'], part['labels']) ==
              (manifest['incidents'], manifest['actions'], manifest['labels']))
        check(Counter(x['source']['dataset'] for x in rows) == manifest['sources'])
        for row in rows:
            for sid in row['source']['sessions']:
                check(sid not in seen)
                seen.add(sid)
        partitions[key] = part
        combined.extend(rows)
    total = summarize(combined)
    return dict(revision=REV, parts=partitions, total=total)


if __name__ == '__main__':
    result = audit()
    check(result == decode((HERE/'result.json').read_bytes()))
    print(json.dumps(result['total'], sort_keys=True))
