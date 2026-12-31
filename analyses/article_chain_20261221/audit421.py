"""Reconstruct raw pause hints from sealed, in-memory 421 prefixes only."""
from collections import Counter

from erased363 import operation, require
from score405 import independently_due


def _snap(previous, current):
    if current is None:
        return previous
    require(type(current) is tuple and len(current) == 2 and type(current[0]) is int
            and current[0] >= 0 and type(current[1]) is str and current[1].strip()
            and current[1] != 'registry')
    require(previous is None or current == previous or current[0] > previous[0])
    return current


def _first(groups, bound, *, assume_last=False):
    """Earliest eligible batch. A proved code is neither zero nor a reset.

    Compute over the whole prefix each time. The start of the surviving
    interval is the first read after the last possible restart, not a clock
    inferred from the current pause or the time at which its signal arrived.
    """
    start = 0
    for i, (batch, wake, witnessed) in enumerate(groups):
        if i == 0:
            if not batch or batch[0][:2] not in (('G', 200), ('G', None)):
                return None
            batch = batch[1:]
        if not batch or batch[0][0] not in ('D', 'C', 'X'):
            return None
        code = batch[0][1]
        if len(batch) == 1:
            if code == 409:
                return None
            continue
        if len(batch) != 2 or batch[1][0] != 'G':
            return None
        if code == 409 or (code is None and not witnessed
                           and not (assume_last and i == len(groups)-1)):
            start = i+1
            continue
        sent = groups[start][0][int(start == 0)][2]
        if code != 0 and wake is not None and wake >= sent+bound+1000:
            return i
    return None


def audit(row, dwell):
    """Check all four raw outputs per pause, before merging with other hints.

    'hidden' counts obscured reads followed by G in paused batches.
    'decisive' limits these to a live, as-yet-unsignalled prefix where
    excluding zero and 409 at this very read would suffice for a first hint.
    Neither denominator is a count of independently verified transitions.
    """
    require(type(dwell) is int and dwell in (0, 1))
    bound = (176_000_000, 616_000_000)[dwell]
    totals = Counter(hidden=0, proved=0, unproved=0, hidden_409=0, hidden_0=0,
                     false_proof=0, decisive=0, decisive_proved=0, decisive_unproved=0,
                     full=0, blind=0, loss=0, blind_loss=0, pauses=0, flags=0)
    for jobs in row['jobs']:
        offset = 0
        for job in jobs:
            calls, edges, evidence = job['calls'], job['edges'], job['proofs']
            require(len(calls) == len(edges) == len(evidence))
            groups, plain = [], ([], [])
            cursor = 0
            last = wake = None
            for pause, gate, extra in zip(job['pauses'], job['gate'], job['augment'], strict=True):
                rank = pause[0]
                enter, _, _, _, resume = gate
                current, ((full, blind), (loss, blind_loss)) = extra
                require(cursor <= rank <= len(calls) and enter <= resume)
                batch = [[], []]
                for i in range(cursor, rank):
                    _, (site, method, path), _, _, back, actual, _ = calls[i]
                    op = operation((site, method, None, path))
                    require((site == 'registry') == (op == 'G'))
                    require(edges[i] < back < enter and (wake is None or wake < edges[i]))
                    before, after, delivered = evidence[i]
                    require(type(delivered) is bool)
                    last = _snap(_snap(last, before), after)
                    batch[0].append((op, actual, edges[i]))
                    obscured = (offset+i+13) % 32 < 4
                    batch[1].append((op, None if obscured else actual, edges[i]))
                last = _snap(last, current)
                if rank:
                    for k in (0, 1):
                        plain[k].append((batch[k], wake))
                    # Strip only the initial G. A G followed by O on a normal
                    # job is not a D/C/X followed by a fresh registry query.
                    read = cursor + int(not groups)
                    hidden = proof = False
                    if (rank == read+2 and batch[0][-2][0] in ('D', 'C', 'X')
                            and batch[0][-1][0] == 'G'):
                        before, after, delivered = evidence[read]
                        proof = (delivered and current is not None and before == after == current
                                 and current[1] == calls[read][1][0])
                        actual = calls[read][5]
                        totals['false_proof'] += int(proof and actual in (0, 409))
                        hidden = batch[1][-2][1] is None
                        if hidden:
                            totals['hidden'] += 1
                            totals['proved' if proof else 'unproved'] += 1
                            totals['hidden_409'] += int(actual == 409)
                            totals['hidden_0'] += int(actual == 0)
                    groups.append((batch[1], wake, proof))
                    if hidden and _first(groups, bound, assume_last=True) == len(groups)-1:
                        totals['decisive'] += 1
                        totals['decisive_proved' if proof else 'decisive_unproved'] += 1
                # The 405 predicate stays true after the first hint. Its
                # rising edge alone is the raw, single-use output.
                for name, value, prefix in (('full', full, plain[0]), ('blind', blind, plain[0]),
                                            ('blind_loss', blind_loss, plain[1])):
                    first = (rank > 0 and independently_due(prefix, bound)
                             and not independently_due(prefix[:-1], bound))
                    require(value == (4 if first else None))
                    totals[name] += int(first)
                first = rank > 0 and _first(groups, bound) == len(groups)-1
                require(loss == (4 if first else None))
                totals['loss'] += int(first)
                totals['pauses'] += 1
                totals['flags'] += 4
                cursor, wake = rank, resume
            offset += len(calls)
    require(totals['false_proof'] == 0 and totals['full'] == totals['blind'])
    require(totals['hidden'] == totals['proved']+totals['unproved'])
    require(totals['decisive'] == totals['decisive_proved']+totals['decisive_unproved'])
    return totals
