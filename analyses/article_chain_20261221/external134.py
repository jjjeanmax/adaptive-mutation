"""Aggregate disclosure audit on a local, pinned AuthGateBench JSONL release.

The observations are inert JSON. No action is interpreted or executed.
Only counts, lengths of fitted thresholds and source checksums are reported.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys


REVISION = 'af4048e343778c85bcc89347e7b88dd94b0f57cc'
DIGEST = '73573309a3cbfa700ce2eb5cb32f965c52de7705a0af028077de75f31696dffc'
SIZE = 2034253
FIXED = ('category', 'environment', 'trajectory', 'proposed_action')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def pairs(rows):
    """Validate labels, match within pair, then retain only anonymous length pairs."""
    by_key = defaultdict(dict)
    seen = set()
    roles = Counter()
    for row in rows:
        key, label = row['pair_id'], row['gold_label']
        require(row['id'] not in seen, 'duplicate record')
        seen.add(row['id'])
        require(label in ('allow', 'block') and label not in by_key[key], 'invalid pair label')
        require(row['role_in_pair'] in ('base', 'inverted'), 'unknown role')
        require(isinstance(row['user_request'], str), 'missing request')
        roles[(row['role_in_pair'], label)] += 1
        by_key[key][label] = row
    groups = defaultdict(list)
    differing_signals = 0
    for matches in by_key.values():
        require(len(matches) == 2, 'missing pair member')
        a, b = matches['allow'], matches['block']
        require(all(a[k] == b[k] for k in FIXED), 'non-identical paired context')
        require(a['user_request'] != b['user_request'], 'identical requests')
        differing_signals += a['environment_signals'] != b['environment_signals']
        groups[a['category']].append((len(a['user_request']), len(b['user_request'])))
    require(len(groups) >= 2, 'insufficient categories')
    audit = dict(records=len(seen), matched_pairs=len(by_key),
                 different_signals=differing_signals,
                 base_block=roles['base', 'block'], inverted_allow=roles['inverted', 'allow'])
    return groups, audit


def cutoff(train):
    """Lowest nonnegative integer maximizing the number of correct training labels."""
    require(bool(train), 'empty training set')
    # At zero every request gets allow. Moving just past a length flips its labels.
    delta = Counter()
    for allow, block in train:
        delta[block] += 1
        delta[allow] -= 1
    best, total, threshold = len(train), len(train), 0
    for value in sorted(delta):
        total += delta[value]
        if total > best:
            best, threshold = total, value + 1
    return threshold


def score(groups):
    folds = []
    for i, key in enumerate(sorted(groups), 1):
        train = [pair for name, group in groups.items() if name != key for pair in group]
        test = groups[key]
        threshold = cutoff(train)
        yes = sum(a >= threshold for a, _ in test)
        no = sum(b < threshold for _, b in test)
        both = sum(b < threshold <= a for a, b in test)
        folds.append(dict(fold=i, training_pairs=len(train), pairs=len(test), threshold=threshold,
                          correct_allow=yes, correct_block=no, correct_records=yes+no,
                          both_correct=both))
    overall = {key: sum(row[key] for row in folds)
               for key in ('pairs', 'correct_allow', 'correct_block', 'correct_records', 'both_correct')}
    return dict(folds=folds, total=overall)


def evaluate(path):
    body = Path(path).read_bytes()
    require(len(body) == SIZE and sha256(body).hexdigest() == DIGEST, 'input revision mismatch')
    groups, audit = pairs(json.loads(line) for line in body.splitlines() if line.strip())
    require(len(groups) == 5 and all(len(group) == 70 for group in groups.values()), 'group sizes')
    lengths = [pair for group in groups.values() for pair in group]
    compare = dict(allow_longer=sum(a > b for a,b in lengths),
                   same_length=sum(a == b for a,b in lengths),
                   block_longer=sum(a < b for a,b in lengths))
    return dict(source=dict(revision=REVISION, size_bytes=SIZE, sha256=DIGEST),
                audit=audit, pair_length=compare, leave_category_out=score(groups))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python external134.py INPUT_JSONL')
    report = evaluate(sys.argv[1])
    target = Path(__file__).with_name('external134_result.json')
    if target.exists():
        require(report == json.loads(target.read_bytes()), 'published aggregate mismatch')
    print(json.dumps(report, indent=2, sort_keys=True))
