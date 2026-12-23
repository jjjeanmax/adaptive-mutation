"""Retrospective check on the frozen mandate52 inputs, without new deadlines."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
DATA = HERE / 'mandate52'
sys.path.insert(0, str(DATA))
import verify52
import recount
from workflow_phase_review import task_need
from second import read_log, require

PAIRS = {'clean', 'shared_error', 'joint_error', 'all_error'}


def compare(data, review, effect, need, tick):
    """Only before-decision values. Do not select one source after a conflict."""
    base = task_need.estimate(data, review, effect, need, tick, exercise=True)
    if len(base['phases']) != 1:
        return base, None
    votes = task_need.read_evidence(data, need, tick)
    if len(votes) != 2 or votes[0] != votes[1]:
        return base, None
    deficit, = (target - avail for account, avail, target in need['plan']['stock']
                if account == votes[0] and target > avail)
    if deficit == need['hold']['units']:
        return base, None
    broad = task_need.estimate(data, review, effect, need, tick)
    require(set(base['phases']) < set(broad['phases']), 'not a widening')
    return dict(broad, reason='inconsistent_units'), deficit


def stress(data, review, effect, need, tick, deficit):
    """In memory, make the two published quantities agree, even if both are wrong."""
    if deficit is not None:
        need = dict(need, hold=dict(need['hold'], units=deficit))
    return compare(data, review, effect, need, tick)[0]


def signature(data, review, effect, need, tick):
    """Unsigned amounts and identifiers omitted. Preserve the history of directions."""
    votes = task_need.read_evidence(data, need, tick)
    require(len(votes) == 2 and votes[0] == votes[1], 'expected agreeing directions')
    touched, = (a for a, units in effect['effects'] if units)
    kind = task_need.estimate(data, review, effect, need, tick)['phases'][1]
    return (kind, data['part'], review['doc']['allowed'] == votes[0], touched == votes[0])


def score(bucket, truth, answer):
    phases = answer['phases']
    require(not answer['automatic_defender_action_authorized'], 'unexpected authorization')
    bucket['n'] += 1
    bucket['correct'] += int(phases == [truth])
    bucket['excluded'] += int(truth not in phases)
    bucket['ambiguous'] += int(len(phases) > 1 and truth in phases)


def analyze(root):
    grid = verify52.archive(root)
    truth = recount.reference_rows(root)
    events = read_log(root/'events.jsonl', 'obs')
    receipts = read_log(root/'received.jsonl')
    require(events.keys() == truth.keys() == receipts.keys(), 'different roster')
    baseline, guarded, coherent = Counter(), Counter(), Counter()
    by_role = defaultdict(Counter)
    changes, wrong, fixed = Counter(), Counter(), Counter()
    groups, history = defaultdict(Counter), {}
    unlabelled = 0
    for i, (pair, event) in enumerate(events.items()):
        obs, res = event['obs'], event['result']
        old = res['reply']['answer']
        args = (obs, res['review'], res['effect'], res['need'], old['tick'])
        require(task_need.estimate(*args, exercise=True) == old, 'inconsistent baseline')
        new, discrepancy = compare(*args)
        control = stress(*args, discrepancy)
        require(control == old, 'coherent alternative changed original decision')
        role = truth[pair][0]
        if role == 'unknown':
            require(new == old, 'unlabelled was recoded')
            unlabelled += 1
            continue
        score(baseline, role, old)
        score(guarded, role, new)
        score(coherent, role, control)
        score(by_role[role], role, new)
        case = grid[i // 4][1]
        if discrepancy is not None:
            changes[case] += 1
            if role in old['phases']:
                fixed[case] += 1
        if role not in new['phases']:
            wrong[case] += 1
        if case in PAIRS:
            key, part = pair
            require((part == 2) == (key in history), 'history order')
            prefix = history.get(key, ()) + (signature(*args),)
            history[key] = prefix
            groups[prefix][role] += 1
    require(all(len(c) == 2 and len(set(c.values())) == 1 for c in groups.values()), 'not balanced')
    return dict(original=baseline, widened=guarded, matched_units=coherent, unlabelled=unlabelled,
                by_role=dict(by_role), widened_in=changes, correct_widened=sum(fixed.values()),
                remaining_exclusions=wrong, direction_histories=dict(
                    groups=len(groups), n=sum(sum(g.values()) for g in groups.values()),
                    best_singletons=sum(max(g.values()) for g in groups.values())))


if __name__ == '__main__':
    result = {guest: analyze(DATA/guest) for guest in ('internal', 'mtd')}
    expected = HERE/'quantity52.json'
    if sys.argv[1:] == ['--save']:
        with expected.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    require(result == json.loads(expected.read_bytes()), 'unexpected quantity replay')
    for guest, row in result.items():
        print(guest, row['widened'], row['widened_in'], row['remaining_exclusions'], row['direction_histories'])
