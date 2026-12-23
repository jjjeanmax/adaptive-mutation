"""Paired retrospective restriction at use on the pinned two-guest records.

No new timings. A veto can only narrow an existing exercise permission.
Neither session index nor inaccessible source or label is passed to the rule.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

DATA = Path(__file__).resolve().parent / 'delegation53'
sys.path.insert(0, str(DATA))
import verify53
import second53
from workflow_phase_review import task_department as rule
from workflow_phase_review.task_live_object import mechanism


def restriction(data, result, rcpt):
    """Classify a recorded permission using only the consumer's last reads."""
    if rcpt['accepted'] is not True:
        return 'prior_veto'
    answer = result['reply']['answer']
    use = rcpt['use']
    if not rule.usable(data, result['review'], result['effect'], result['need'],
                       result['authority'], answer, rcpt['received'], rcpt['last'],
                       rcpt['final_need'], rcpt['final_authority'], use):
        return 'invalid'
    if answer['reason'] == 'derived_only':
        return 'fallback'
    try:
        account = rule.resolve(data, rcpt['final_authority'], receipts=True)
    except rule.ERRORS:
        return 'invalid'
    try:
        planned = rule.unanimous(data, rcpt['last'], rcpt['final_need'], use)
    except rule.ERRORS:
        return 'no_unanimity'
    return 'agreement' if account == planned else 'conflict'


def feature(data, result, rcpt):
    """Normalized conflict directions. No account names, time, amounts or hidden facts."""
    authority = rule.resolve(data, rcpt['final_authority'], receipts=True)
    planned = rule.unanimous(data, rcpt['last'], rcpt['final_need'], rcpt['use'])
    touched, = [a for a, units in result['effect']['effects'] if units]
    return (mechanism(data['key'][3], data['work']), data['part'],
            authority == planned, touched == authority, touched == planned)


def bounds(grouped):
    return dict(groups=len(grouped), total=sum(g.total() for g in grouped.values()),
                ceiling=sum(max(g.values()) for g in grouped.values()),
                mixed=sum(len(g) > 1 for g in grouped.values()))


def analyze(name):
    root = DATA / name
    grid = verify53.archive(root)
    truth = second53.reference_rows(root)
    events = second53.read_log(root / 'events.jsonl', 'obs')
    receipts = second53.read_log(root / 'received.jsonl')
    require = second53.require
    require(len(events) == 10240 and events.keys() == receipts.keys() == truth.keys(), 'roster')
    modes = ('as_recorded', 'veto_conflict', 'also_veto_fallback')
    scores = {mode: {role: dict(n=0, right=0, wrong=0, withheld=0)
                     for role in second53.ROLES} for mode in modes}
    rejected, history = defaultdict(Counter), {}
    two, three = defaultdict(Counter), defaultdict(Counter)
    skipped = 0
    for i, (pair, row) in enumerate(events.items()):
        key, part = pair
        data, result, rcpt = row['obs'], row['result'], receipts[pair]
        state = restriction(data, result, rcpt)
        require(state != 'invalid', 'original admission failed verification')
        require(second53.checksum(result) == rcpt['answer_digest'], 'different reply')
        require(key[-1] == i // 4 + 1 and part == (i % 4) // 2 + 1, 'schedule alignment')
        case = grid[i // 4][1]
        role = truth[pair]['truth']
        if role == 'unknown':
            require(state == 'prior_veto', 'accepted unlabelled')
            skipped += 1
            continue
        correct = result['reply']['answer']['phases'] == [role]
        for mode, permitted in zip(modes, (rcpt['accepted'], state not in ('prior_veto','conflict'),
                                           state not in ('prior_veto','conflict','fallback'))):
            score = scores[mode][role]
            score['n'] += 1
            score[('right' if correct else 'wrong') if permitted else 'withheld'] += 1
        if state == 'conflict':
            rejected[case]['right' if correct else 'wrong'] += 1
        if case in ('issuer_error', 'bad_planning', 'copies_consistent'):
            require(state == 'conflict', 'expected a disagreement')
            suffix = feature(data, result, rcpt)
            history[key] = history.get(key, ()) + (suffix,)
            require(len(history[key]) == part, 'prefix')
            three[history[key]][role] += 1
            if case != 'copies_consistent':
                two[history[key]][role] += 1
    return dict(unlabelled=skipped, scores=scores, blocked=dict(rejected),
                issuer_vs_planner=bounds(two), with_copies=bounds(three))


if __name__ == '__main__':
    comparison = {name: analyze(name) for name in verify53.PINS}
    out = DATA.parent / 'source_conflict53.json'
    if sys.argv[1:] == ['--write']:
        with out.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(comparison, f, indent=2, sort_keys=True)
            f.write('\n')
    else:
        verify53.require(not sys.argv[1:] and comparison == json.loads(out.read_bytes()),
                         'changed restriction tally')
    for name, row in comparison.items():
        print(name, row['blocked'], row['issuer_vs_planner'], row['with_copies'])
        for mode, counts in row['scores'].items():
            print(mode, {key: sum(v[key] for v in counts.values()) for key in counts['q0']})
