"""Retrospective transfer of the fixed review observer. No task labels."""
from datetime import datetime
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

from sources import capture

MONITOR = Path(__file__).resolve().parents[1] / 'real38' / 'monitor'
DIGEST = 'ec177299d64279a7c4eb7e6ea27be080b9f9d7d74738fc62a9d0a0daf5c8a1b6'
if sha256((MONITOR/'observer.py').read_bytes().replace(b'\r\n', b'\n')).hexdigest() != DIGEST:
    raise ValueError('review rule changed')
sys.path.insert(0, str(MONITOR))
from observer import Review, predict

STATES = {'APPROVED': 'approval', 'COMMENTED': 'comment', 'CHANGES_REQUESTED': 'change'}
HORIZONS = (300, 60, 0)


def seconds(value):
    if not value.endswith('Z'):
        raise ValueError('UTC timestamps required')
    return int(datetime.fromisoformat(value[:-1] + '+00:00').timestamp())


def histories(reviews, dismissals, cut, bot_only):
    """Enumerate possible prefixes. Never treat a current dismissal as a past veto."""
    known = {(submitted, rev): (seconds(at), old.upper())
             for at, old, submitted, rev, _ in dismissals}
    if len(known) != len(dismissals):
        raise ValueError('ambiguous dismissal')
    fixed, missing, comments = [], [], []
    for state, submitted, rev, kind, own, bot in reviews:
        start = seconds(submitted)
        if start >= cut or (bot_only and not bot):
            continue
        if not rev:
            if state != 'COMMENTED':
                raise ValueError('unbound decision')
            comments.append(start)
            continue
        if state == 'DISMISSED':
            if (submitted, rev) not in known:
                # Missing old state and time. Only an old approval can be
                # withdrawn in a way that changes this specific observer.
                yes = Review(start, 'approval', rev, kind, own)
                choices = [(yes,), (Review(start, 'change', rev, kind, own),),
                           (Review(start, 'comment', rev, kind, own),)]
                if start + 1 < cut:
                    choices.append((yes, Review(start + 1, 'withdrawal', rev, target_time=start)))
                missing.append(choices)
                continue
            at, state = known[submitted, rev]
            if at <= start:
                raise ValueError('invalid dismissal time')
            if state == 'APPROVED' and at < cut:
                fixed.append(Review(at, 'withdrawal', rev, target_time=start))
        fixed.append(Review(start, STATES[state], rev, kind, own))

    for variant in product(*missing):
        prefix = fixed + [item for events in variant for item in events]
        # An unbound comment can only veto an existing selection by
        # naming a different revision. Both extremes cover every output.
        choice = predict(prefix, cut, check_conflicts=False).revision
        if comments and choice:
            for rev in (choice, 'other-than-' + choice):
                yield prefix + [Review(t, 'comment', rev) for t in comments]
        else:
            yield prefix


def forecasts(reviews, dismissals, cut, bot_only=False):
    variants = {'last': set(), 'checked': set()}
    for prefix in histories(reviews, dismissals, cut, bot_only):
        for name, options in variants.items():
            options.add(predict(prefix, cut, check_conflicts=name == 'checked').revision)
    return variants


def score(options, head):
    if len(options) != 1:
        return 'ambiguous'
    choice, = options
    if choice is None:
        return 'hold'
    return 'same' if choice == head else 'different'


def report(row, bot_only=False):
    merged = seconds(row['merged'])
    saved = [forecasts(row['reviews'], row['dismissals'], merged - h, bot_only)
             for h in HORIZONS]
    # Only the retrospective scorer sees the merged revision and outcomes.
    head = row['head']
    result = {key: [score(v[key], head) for v in saved] for key in saved[0]}
    result['possible_match'] = [head in v['checked'] for v in saved]
    offsets = [seconds(s) - merged for s, _ in row['inline']]
    result['inline'] = [sum(x < 0 for x in offsets), offsets.count(0), sum(x > 0 for x in offsets)]
    result['span'] = [min(offsets), max(offsets)] if offsets else []
    return result


def run():
    data = capture.verify()
    rows = data['events.json']['rows']
    revert, merge, before = data['revert.json']
    capture.check(merge['parents'] == [before['commit'], rows[2]['head']])
    return {'horizons_seconds': HORIZONS, 'revert_tree_restored': revert['tree'] == before['tree'],
            'all': {r['n']: report(r) for r in rows},
            'CodeRabbit': {r['n']: report(r, True) for r in rows if r['repo'] == capture.LIGHT}}


if __name__ == '__main__':
    print(json.dumps(run(), sort_keys=True))
