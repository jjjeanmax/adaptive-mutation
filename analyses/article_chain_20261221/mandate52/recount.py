"""Recount from planner snapshots, original mandates and physical balance changes.

The public channels and their possible distortions do not define the reference.
This module does not read scenarios or execute any decision rule.
"""
import json
from pathlib import Path
import sys

CHAIN = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CHAIN / 'effect50'), str(CHAIN / 'authority51')]
try:
    from second import ROLES, checksum, database, mechanism, read_log, references, require
    from logical import local
finally:
    del sys.path[:2]


LIMIT_NS = 250_000_000


def deficient_account(plan, doc):
    require(set(plan) == {'key', 'part', 'path', 'accounts', 'stock', 'at'}
            and all(checksum(plan[k]) == checksum(doc[k])
                    for k in ('key', 'part', 'path', 'accounts')), 'planner binding')
    require(type(plan['at']) is int and type(doc['at']) is int
            and 0 < plan['at'] < doc['at'], 'plan must precede mandate')
    stock = plan['stock']
    require(type(stock) is list and len(stock) == 2 and
            all(type(row) is list and len(row) == 3 and type(row[0]) is str
                and all(type(v) is int and v >= 0 for v in row[1:]) for row in stock)
            and {row[0] for row in stock} == set(doc['accounts']), 'stock records')
    deficient = [a for a, available, required in stock if available < required]
    require(len(deficient) == 1 and deficient[0] == doc['allowed'], 'original mandate disagrees with deficit')
    return deficient[0]


def reference_rows(folder):
    """Fully reconstruct the references before reading the predicted phases."""
    plans = read_log(Path(folder) / 'intent.jsonl')
    with local(folder) as root:
        refs = references(root)
        require(refs.keys() == plans.keys(), 'intent coverage')
        with database(root / 'orders.sqlite') as db:
            require(db.execute('SELECT COUNT(*) FROM mandate').fetchone()[0] == len(refs),
                    'original mandate count')
            withdrawal = {}
            for tx, part, at in db.execute('SELECT tx,part,at FROM withdrawal'):
                require(type(part) is int and (tx,part) not in withdrawal
                        and type(at) is int and at > 0, 'withdrawal')
                withdrawal[tx,part] = at
        with database(root / 'use.sqlite') as db:
            changes = {}
            for tx, part, account, lo, hi in db.execute('SELECT tx,part,account,opening,closing FROM postings'):
                pair = changes.setdefault((tx,part), {})
                require(account not in pair, 'duplicate posting')
                pair[account] = hi - lo
    out = {}
    for pair, (doc, work, probe, label) in refs.items():
        key, part = pair
        scope = key[3],part
        plan = plans[pair]
        assigned = deficient_account(plan, doc)
        ledger = changes.pop(scope)
        require(set(ledger) == set(plan['accounts']), 'posting scope')
        touched = {a for a, delta in ledger.items() if delta != 0}
        truth = ('unknown' if not touched else 'q0' if touched == {assigned}
                 else mechanism(key[3], work))
        require(truth == label, 'role disagreement')
        out[pair] = (truth, plan['at'], doc['at'], work, probe, withdrawal.pop(scope, None))
    require(not changes and not withdrawal, 'orphan posting or withdrawal')
    return out


def role_counts():
    return dict(n=0, correct=0, excluded=0, ambiguous=0, late=0)


def report(folder):
    folder = Path(folder)
    refs = reference_rows(folder)
    events = read_log(folder / 'events.jsonl', 'obs')
    receipts = read_log(folder / 'received.jsonl')
    require(events.keys() == refs.keys() == receipts.keys(), 'decision coverage')
    out = dict(n=len(refs), roles={q:role_counts() for q in ROLES}, accepted=0,
               wrong_accepted=0, unlabelled=0, revoked_total=0, revoked_accepted=0)
    for pair, (truth, intent, order, work, probe, withdrawal) in refs.items():
        key, part = pair
        event, record = events[pair], receipts[pair]
        obs, result = event['obs'], event['result']
        require(all(checksum([row['key'], row['part']]) == checksum([key, part])
                    for row in (obs, record)), 'observation binding')
        answer = result['reply']['answer']
        require(checksum(result) == record['answer_digest'], 'reply digest')
        require(checksum(obs['work']) == checksum(work) and obs['arrived'] == record['returned'],
                'observer input')
        begin, tick, received, use = obs['begin'], answer['tick'], record['received'], record['use']
        prior = begin if part == 1 else receipts[key,1]['use']
        require(begin == events[key,1]['obs']['begin'], 'shared start')
        times = [prior, intent, order, obs['seen'], probe, record['query'], obs['arrived'],
                 tick, result['issued'], received, use]
        require(all(type(t) is int and t > 0 for t in times)
                and times == sorted(times) and obs['arrived'] < tick, 'clock order')
        for channel in ('effect', 'review', 'need'):
            check_read(result[channel], obs['arrived'], tick)
        for channel in ('last', 'final_need'):
            check_read(record[channel], received, use)
        if withdrawal is not None:
            require(probe < withdrawal < use, 'unexpected withdrawal time')
        accepted, phases = record['accepted'], answer['phases']
        require(type(accepted) is bool and type(phases) is list and phases
                and len(set(phases)) == len(phases) and set(phases) <= set(ROLES)
                and (not accepted or len(phases) == 1), 'invalid acceptance or phases')
        out['accepted'] += accepted
        out['revoked_total'] += withdrawal is not None
        out['revoked_accepted'] += accepted and withdrawal is not None
        if truth == 'unknown':
            out['unlabelled'] += 1
            continue
        out['wrong_accepted'] += accepted and truth not in phases
        on_time = received - begin < LIMIT_NS
        c = out['roles'][truth]
        c['n'] += 1
        c['correct'] += on_time and phases == [truth]
        c['excluded'] += truth not in phases
        c['ambiguous'] += len(phases) > 1 and truth in phases
        c['late'] += not on_time
    return out


def check_read(row, earliest, cutoff):
    require(row is None or type(row['at']) is int and earliest <= row['at'] < cutoff,
            'read outside window')


if __name__ == '__main__':
    for name in sys.argv[1:]:
        print(json.dumps({name:report(name)}, indent=2, sort_keys=True))
