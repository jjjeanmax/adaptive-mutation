"""Passive 326C check restricted to the saved 450 two-line schedules. No archive."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture322 as old
import controls298b as control
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, FORWARD, OPEN, READ_REMOTE
from phase_request_ingress import Grant
from phase_request_outcome_history import Note

PIN = '2c86985d6f513a37ca3949a4ef695b5e3724c43b22e2ad6ddd0e1314b31d676c'
FILE = HERE/'forecasts326c.json'


def require(test, reason):
    if not test:
        raise ValueError(reason)


def schedules():
    source = (HERE/'controls298b.json').read_bytes().replace(b'\r\n', b'\n')
    require(sha256(source).hexdigest() == PIN, 'schedule digest')
    jobs = [(order, (p, q), interval)
            for order, p, q, interval, *_ in json.loads(source)['rows']]
    require(len(jobs) == len(set(jobs)) == 450, 'schedule coverage')
    require(jobs == list(control.cases()), 'schedule order')
    return jobs


def simulate(case, mode, swap):
    order, alternatives, interval = case
    suffix = iter(alternatives)
    outcome = None
    aliases = {'A': 'x' if swap else 'y', 'B': 'y' if swap else 'x'}
    for idx, lane in enumerate('ABBB'+order):
        if idx < 2:
            kind = OPEN
        elif idx < 4:
            kind = FORWARD
        else:
            kind = next(suffix) if lane == 'B' else CATALOG
        before = aliases[lane]
        token = str(idx)
        verb = 'GET' if kind in (CATALOG, READ_REMOTE) else 'POST'
        call = Call(token, before, verb, 0, kind)
        seen = notes = ()
        if outcome is not None and mode == 'opened':
            prior, origin, after, at = outcome
            seen = (Seen(prior, after, at),)
            notes = (Note(prior, origin, after, at, at, True),)
        yield ((idx+1)*interval, call, seen, None, None, notes)
        if kind == OPEN:
            aliases[lane] = 'linked'+before
        after = aliases[lane]
        joined = idx == 3 or kind == READ_REMOTE
        amount = 73 if kind == CATALOG else 1212 if kind == READ_REMOTE else (
                 50 if kind == FORWARD and not joined else 47)
        yield (Result(token, after, 200, joined), True if kind == OPEN else None,
               amount, kind == OPEN)
        outcome = token, before, after, (idx+1)*interval+1


def baseline(factory, case, mode, swap):
    engine = factory()
    events = simulate(case, mode, swap)
    source = control.observations(mode, *case, reverse=swap)
    results = []
    for event in events:
        require(event == next(source), 'observation mismatch')
        call = event[1]
        results.append(engine.issue(event))
        end = next(events)
        require(end == next(source), 'outcome mismatch')
        response, verified, size, opened = end
        if opened:
            grant = Grant(call.token, call.before, call.service, response.after, verified)
            ok = engine.finish(call.token, authorizations=(grant,))
        else:
            ok = engine.finish(call.token, ordinary=(response, verified, size))
        require(ok and not engine.broken, 'unresolved input')
    require(next(source, None) is None and len(results) == 9, 'event coverage')
    return results


def candidate(factory, table, case, mode, swap):
    # Compose the four previous stages independently of the 326C wrapper.
    from phase_request_kind_check import KindCheck
    from phase_request_line_history import LineHistory
    from phase_request_opening_order import OpeningOrder
    from phase_request_prefix_evidence import PrefixEvidence
    from phase_request_intake_history import IntakeHistory

    model = IntakeHistory(factory(), table)
    base = baseline(factory, case, mode, swap)
    branches = [(KindCheck(table), OpeningOrder(), LineHistory(complete_start=known),
                 PrefixEvidence()) for known in (True, False, True)]
    stream = simulate(case, mode, swap)
    output = []
    for pos, event in enumerate(stream):
        at, call, receipts = event[:3]
        # The second transfer in the opening prefix is a join. All suffix
        # transfers are handoffs. This is the handler, not the later result.
        detail = ('J' if pos == 3 else 'H') if call.kind == FORWARD else None
        issued = model.issue(event, subtype=detail)
        require(not model.disabled and issued.base == base[pos], 'base changed')
        expected = [base[pos]]
        for number, (kind, order, line, prefix) in enumerate(branches):
            arg = detail if number < 2 else None
            first = kind.issue(base[pos], at, call, receipts, subtype=arg)
            second = order.issue(first, at, call, receipts, subtype=arg).wide_second
            third = line.issue(second, at, call, receipts, subtype=arg)[-1]
            fourth = prefix.issue(third, at, call, receipts).widen
            expected.append(63 if base[pos] == 63 else fourth)
        expected.append(expected[0] | expected[1])
        require(expected == list(issued), 'stage disagreement')
        output.append(expected)
        response, verified, size, opened = next(stream)
        if opened:
            grant = Grant(call.token, call.before, call.service, response.after, verified)
            require(verified is True and response.after != call.before, 'grant')
            # Only the successful authorization, no opening HTTP outcome.
            witness = Result(call.token, grant.after, 200, False)
            done = model.finish(call.token, authorizations=(grant,))
        else:
            witness = response
            done = model.finish(call.token, ordinary=(response, verified, size))
        require(done and not model.disabled, 'completion')
        for branch in branches:
            for stage in branch:
                stage.close(witness, verified, verified=opened)
                require(not stage.stopped, 'history unavailable')
    return output


def audit():
    import capture299
    arms = ('base', 'complete', 'unknown', 'merged', 'union')
    factory = old.engines()[0]
    require(old.digest(capture299.MODEL) == capture299.PIN, 'model fingerprint')
    table = json.loads(capture299.MODEL.read_bytes())['tables']['kind']
    raw = FILE.read_bytes()
    doc = json.loads(raw)
    require(tuple(doc['names']) == arms, 'variant order')
    for path in (HERE/'controls298b.py', capture299.MODEL,
                 old.a.LAB/'phase_request_intake_history.py'):
        require(old.digest(path) == doc['pins'][path.name], 'inconsistent source')
    for mode in ('opened', 'missing'):
        columns = [Counter() for _ in range(5)]
        for case, fixed in zip(schedules(), doc['controls'][mode], strict=True):
            original = candidate(factory, table, case, mode, False)
            swapped = candidate(factory, table, case, mode, True)
            require(original == swapped and original[-5:] == fixed, 'saved outputs or aliases')
            for row in fixed:
                for counts, mask in zip(columns, row, strict=True):
                    require(type(mask) is int and 1 <= mask <= 63, 'mask')
                    counts[mask] += 1
        for arm, counts in zip(arms, columns, strict=True):
            right = counts[1]
            wrong = sum(n for mask, n in counts.items() if not mask & 1)
            require(counts.total() == 2250, 'coverage')
            if arm == 'base' and mode == 'opened':
                require(counts == {1:862, 2:1097, 4:96, 16:195}, '322 control')
            if mode == 'missing':
                require(counts[63] == 2250, 'unobserved receipts')
            print(mode, arm, 'right/excluded/undecided', right, wrong, 2250-right-wrong)
    require(FILE.read_bytes() == raw, 'file changed')
    print('verified', sha256(raw).hexdigest())


if __name__ == '__main__':
    require(len(sys.argv) == 1, 'no arguments')
    audit()
