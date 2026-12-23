"""Recount of the two-part trial from the owner and recipient records.

No plan, condition, task bit, driver or estimator is used. Truth is fixed by
the original mandate and recipient balances. A recorded acceptance can be
consistent with the available records yet wrong about the original mandate.
"""
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'effect50'))
try:
    from second import ROLES, checksum, database, mechanism, read_log, references, require
finally:
    sys.path.pop(0)


LIMIT = 250_000_000


def score(c, truth, answer, on_time):
    c['n'] += 1
    c['correct'] += on_time and answer == [truth]
    c['excluded'] += truth not in answer
    c['ambiguous'] += len(answer) > 1 and truth in answer
    c['late'] += not on_time


def classify(revoked_at, tick, received, use):
    """The trial schedules withdrawals either before observation or after delivery."""
    if revoked_at is None:
        return 'active'
    require(type(revoked_at) is int and revoked_at > 0, 'withdrawal time')
    if revoked_at < tick:
        return 'before_tick'
    require(received < revoked_at < use, 'unexpected withdrawal interval')
    return 'after_tick'


def matching_scope(reference, visible):
    if visible is None:
        return False
    return (visible['allowed'] in reference['accounts']
            and checksum(dict(reference, allowed=visible['allowed'])) == checksum(visible))


def check_one(entry, receipt, reference, changes, revoked_at, start):
    doc, work, probed, truth = reference
    obs, result = entry['obs'], entry['result']
    answer = result['reply']['answer']
    tick, received, use = answer['tick'], receipt['received'], receipt['use']
    begin = obs['begin']
    require(checksum(result) == receipt['answer_digest'], 'reply digest')
    require(checksum(obs['work']) == checksum(work) and obs['arrived'] == receipt['returned']
            and matching_scope(doc, obs['assignment']), 'observation')
    review, effect, last = result['review'], result['effect'], receipt['last']
    times = [start, doc['at'], obs['seen'], probed, receipt['query'], obs['arrived']]
    if effect is not None:
        times.append(effect['at'])
        expected = dict(key=doc['key'], part=doc['part'], path=doc['path'], receipt=doc['receipt'],
                        payload=checksum(work), effects=changes, at=effect['at'])
        require(checksum(effect) == checksum(expected), 'recipient read')
    if review is not None:
        times.append(review['at'])
    times.extend([tick, result['issued'], received])
    if last is not None:
        times.append(last['at'])
    times.append(use)
    require(all(type(t) is int and t > 0 for t in times) and times == sorted(times)
            and obs['arrived'] < tick and (last is None or last['at'] < use), 'clock order')
    period = classify(revoked_at, tick, received, use)
    if revoked_at is not None:
        require(review is not None and last is not None and probed < revoked_at < last['at']
                and (period != 'before_tick' or revoked_at < review['at']), 'withdrawal chronology')
    require((review is None) == (last is None), 'missing read')
    if review is not None:
        require(review['revoked'] is (period == 'before_tick')
                and last['revoked'] is (period != 'active')
                and checksum(review['doc']) == checksum(last['doc']), 'owner recheck')

    # Use the mandate actually visible at the tick to verify the recorded
    # decision. Only the original mandate is used to *score* that decision.
    visible = None if review is None else review['doc']
    touched = {a for a, units in changes if units}
    kind = mechanism(doc['key'][3], work)
    choices = ['q0', kind]
    if tick >= begin + LIMIT:
        choices = list(ROLES)
    elif (matching_scope(doc, visible) and period != 'before_tick'
          and effect is not None and touched):
        choices = ['q0'] if touched == {visible['allowed']} else [kind]
    require(answer['phases'] == choices and answer['automatic_defender_action_authorized'] is False,
            'unexpected role for available reads')
    accepted = len(choices) == 1 and period == 'active' and use < begin + LIMIT
    require(receipt['accepted'] is accepted, 'acceptance inconsistent with final read')
    return dict(truth=truth, choices=choices, accepted=accepted, period=period,
                timely=received < begin + LIMIT, in_time_at_use=use < begin + LIMIT,
                bad_copy=obs['assignment']['allowed'] != doc['allowed'])


def records(folder):
    folder = Path(folder)
    if __package__:
        from .logical import local
    else:
        from logical import local
    with local(folder) as restored:
        yield from read_records(folder,restored)


def read_records(folder,restored):
    source = references(restored)
    with database(restored / 'orders.sqlite') as db:
        revoked = {(tx,p):at for tx,p,at in db.execute('SELECT tx,part,at FROM withdrawal')}
    with database(restored / 'use.sqlite') as db:
        changes = {}
        for tx,p,a,delta in db.execute(
                'SELECT tx,part,account,closing-opening FROM postings ORDER BY account'):
            changes.setdefault((tx,p), []).append([a, delta])
        visible = {(tx,p):v for tx,p,v in db.execute('SELECT tx,part,visible FROM supply')}
    events = read_log(folder / 'events.jsonl', 'obs')
    receipts = read_log(folder / 'received.jsonl')
    require(events.keys() == source.keys() == receipts.keys(), 'journal coverage')
    for key,p in source:
        if p != 1:
            continue
        begin = start = events[key,1]['obs']['begin']
        for part in (1,2):
            k = key,part
            e, r = events[k], receipts[k]
            pos = key[3],part
            require(e['obs']['begin'] == begin and type(begin) is int
                    and visible[pos] == int(e['result']['effect'] is not None), 'paired clocks or visibility')
            yield check_one(e, r, source[k], changes[pos], revoked.pop(pos,None), start)
            start = r['use']
    require(not revoked, 'unmatched withdrawal')


def report(folder):
    roles = {q:dict(n=0, correct=0, excluded=0, ambiguous=0, late=0) for q in ROLES}
    withdrawals = {period:dict(n=0, singleton=0, timely_singleton=0, accepted=0,
                               wrong_accepted=0, timely_singleton_removed=0, removed_in_time=0)
                   for period in ('active','before_tick','after_tick')}
    copies = dict(n=0, correct=0, excluded=0, ambiguous=0, late=0)
    unlabelled = 0
    for row in records(folder):
        truth, choices = row['truth'], row['choices']
        c = withdrawals[row['period']]
        c['n'] += 1
        singleton = len(choices) == 1
        c['singleton'] += singleton
        c['timely_singleton'] += singleton and row['timely']
        c['accepted'] += row['accepted']
        c['wrong_accepted'] += row['accepted'] and truth not in choices
        c['timely_singleton_removed'] += singleton and row['timely'] and not row['accepted']
        c['removed_in_time'] += singleton and row['in_time_at_use'] and not row['accepted']
        if truth == 'unknown':
            unlabelled += 1
            continue
        score(roles[truth], truth, choices, row['timely'])
        if row['bad_copy']:
            score(copies, truth, choices, row['timely'])
    return dict(roles=roles, withdrawals=withdrawals, unlabelled=unlabelled, bad_copy=copies)


def tally(folder):
    return report(folder)['roles']


if __name__ == '__main__':
    for name in sys.argv[1:]:
        print(json.dumps({name:report(name)}, indent=2, sort_keys=True))
