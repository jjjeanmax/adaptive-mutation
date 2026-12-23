"""Second count of the two registration regimes from closed recipient records.

No live decision code is imported. First reconstruct every reference from
the pre-publication request, original directory and recipient postings.
Only then reconcile the schedule and open the two prediction journals.
"""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'delegation53'))
try:
    from second53 import (LIMIT_NS, ROLES, check_reads, checksum, mechanism,
                          read_log, reference_rows, require)
finally:
    sys.path.pop(0)


MODES = ('owed', 'free')
CASES = ('clean', 'issuer_error', 'bad_planning', 'copies_consistent',
         'no_request', 'neighbor_request', 'wrong_plan', 'withdraw_late',
         'wrong_debt', 'issuer_debt', 'planner_debt', 'no_debt',
         'foreign_debt', 'cancel_debt', 'issuer_redirect', 'planner_redirect')


def schedule(root, refs):
    raw = (root / 'grid.json').read_bytes()
    grid = json.loads(raw)
    expected = set(product(range(1, 6), CASES, product(range(2), repeat=4), MODES))
    require(len(grid) == len(expected) and len(refs) == 4 * len(grid), 'full schedule')
    prepared = json.loads((root / 'prepared.json').read_bytes())
    require(prepared == {'grid': sha256(raw).hexdigest(), 'mode': 'full'}, 'schedule fingerprint')
    # Original registration order defines the two slots. Decision order
    # is randomized independently in each half of a session.
    register = read_log(root / 'register.jsonl')
    require(register.keys() == refs.keys(), 'registration coverage')
    sessions = []
    ids = set()
    rows = list(register)
    for position, (kind, case, bits, mode) in enumerate(grid, 1):
        cell = kind, case, tuple(bits), mode
        require(type(kind) is int and all(type(bit) is int for bit in bits)
                and cell in expected, 'duplicate or invalid cell')
        expected.remove(cell)
        tail = 4 * position
        current = rows[tail-4:tail]
        first, second = current[0][0], current[1][0]
        keys = (first, second)
        block = [(k, p) for p in (1, 2) for k in keys]
        require(first[:2] == second[:2] and first[0] not in ids and first[2] != second[2]
                and first[3] != second[3] and first[5] != second[5]
                and current == block, 'two paired tasks')
        ids.add(first[0])
        for (k, p), bit in zip(block, bits, strict=True):
            ref = refs[k, p]
            require(type(k[-1]) is int and k[-1] == position
                    and register[k, p]['path'] == register[first, 1]['path']
                    and register[k, p]['accounts'] == register[first, 1]['accounts']
                    and ref['work']['page'] == refs[first, 1]['work']['page']
                    and mechanism(k[3], ref['work']) == ROLES[kind]
                    and ref['truth'] == ROLES[kind if bit else 0], 'executed pair vs plan')
        sessions.append((mode, case, keys))
    require(not expected, 'missing schedule cells')
    return sessions


def empty():
    return dict(roles={q: dict(n=0, correct=0, excluded=0, ambiguous=0, late=0)
                       for q in ROLES},
                accepted=0, wrong=0, before=0, veto=0, end_late=0,
                pairs=dict.fromkeys(product((False, True), repeat=2), 0))


def score(summary, pair, ref, event, receipt, begin, case):
    key, part = pair
    obs, result = event['obs'], event['result']
    reply = result['reply']
    answer = reply['answer']
    require(checksum(result) == receipt['answer_digest']
            and all(checksum([r['key'], r['part']]) == checksum(pair) for r in (obs, receipt))
            and checksum(obs['work']) == checksum(ref['work'])
            and obs['arrived'] == receipt['returned'] and obs['begin'] == begin,
            'reply or observation changed')
    tick, arrival = answer['tick'], receipt['received']
    use, end = receipt['use'], receipt['finished']
    times = (begin, ref['start'], ref['order'], obs['seen'], ref['probe'], receipt['query'],
             obs['arrived'], tick, result['issued'], arrival, use, end)
    require(all(type(t) is int and t > 0 for t in times)
            and tuple(sorted(times)) == times and obs['arrived'] < tick, 'clock order')
    check_reads(result, ('effect', 'review', 'need', 'authority', 'debt'), obs['arrived'], tick)
    check_reads(receipt, ('last', 'final_need', 'final_authority', 'final_debt'), arrival, use)

    phases, accepted = answer['phases'], receipt['accepted']
    for offered in (phases, reply['before'], reply['veto']):
        require(type(offered) is list and offered and len(set(offered)) == len(offered)
                and set(offered) <= set(ROLES), 'invalid role set')
    require(type(accepted) is bool and answer['automatic_defender_action_authorized'] is False
            and (not accepted or len(phases) == 1 and end - begin < LIMIT_NS),
            'invalid permission')
    if accepted:
        require(receipt['last']['revoked'] is False
                and checksum(receipt['last']['doc']) == checksum(result['review']['doc'])
                and checksum(receipt['final_need']) ==
                    checksum(dict(result['need'], at=receipt['final_need']['at']))
                and checksum(receipt['final_authority']) ==
                    checksum(dict(result['authority'], at=receipt['final_authority']['at'])),
                'changed permission')
        if answer['reason'] == 'obligation':
            statement = receipt['final_debt']['statement']
            require(statement['cancelled'] is False
                    and checksum(statement) == checksum(result['debt']['statement'])
                    and checksum([statement['key'], statement['part']]) == checksum(pair),
                    'changed obligation')
    revoked = ref['revoked']
    require((revoked is not None) == (case == 'withdraw_late' and part == 2),
            'unexpected withdrawal')
    if revoked is not None:
        require(type(revoked) is int and arrival < revoked < use and not accepted,
                'withdrawn mandate')
    if case == 'cancel_debt' and part == 2:
        require(result['debt']['statement']['cancelled'] is False
                and receipt['final_debt']['statement']['cancelled'] is True
                and not accepted, 'cancelled debt')

    truth = ref['truth']
    timely = arrival - begin < LIMIT_NS
    newok = timely and phases == [truth]
    oldok = timely and reply['before'] == [truth]
    cell = summary['roles'][truth]
    cell['n'] += 1
    cell['correct'] += newok
    cell['excluded'] += truth not in phases
    cell['ambiguous'] += len(phases) > 1 and truth in phases
    cell['late'] += not timely
    summary['accepted'] += accepted
    summary['wrong'] += accepted and truth not in phases
    summary['before'] += oldok
    summary['veto'] += timely and reply['veto'] == [truth]
    summary['pairs'][oldok, newok] += 1
    summary['end_late'] += end - begin >= LIMIT_NS


def report(root):
    root = Path(root)
    refs = reference_rows(root)
    sessions = schedule(root, refs)
    events = read_log(root / 'events.jsonl', 'obs')
    receipts = read_log(root / 'received.jsonl')
    require(events.keys() == receipts.keys() == refs.keys()
            and list(events) == list(receipts), 'decision coverage or order')
    received = iter(receipts)
    out = {mode: empty() for mode in MODES}
    previous = 0
    for mode, case, keys in sessions:
        begin = events[keys[0], 1]['obs']['begin']
        require(previous <= begin, 'overlapping sessions')
        for part in (1, 2):
            window = next(received), next(received)
            require(set(window) == {(k, part) for k in keys}
                    and previous <= min(refs[p]['start'] for p in window)
                    and max(refs[p]['probe'] for p in window) <= receipts[window[0]]['query'],
                    'paired decision interval')
            for pair in window:
                require(receipts[pair]['query'] >= previous, 'overlapping decision checks')
                score(out[mode], pair, refs[pair], events[pair], receipts[pair], begin, case)
                previous = receipts[pair]['finished']
    return out


if __name__ == '__main__':
    for folder in sys.argv[1:]:
        print(folder, report(folder))
