"""Additional episode counts for a verified private transcript, not a new verdict.

Call summarize only AFTER review of the same seven inputs. No paths, model,
hashes or identifiers are returned. The reference intervals, not observed
requests, define the denominator. The application clock must be independent.
"""
from bisect import bisect_right
from collections import defaultdict
from io import BytesIO

import intervals149 as clock
import review149 as original


def _cell(live):
    return dict(n=0, no_requests=0, no_resolved_requests=0, any_right=0,
                any_excluded=0, timely=0 if live else None, late=0 if live else None,
                timing_unknown=0 if live else None,
                first_delay_ns=(dict(n=0, min_lower=None, max_upper=None,
                                     sum_lower=0, sum_upper=0) if live else None))


def _edge(live):
    return dict(n=0, both_right=0, no_request_either=0, no_resolved_either=0,
                both_timely=0 if live else None, new_timely=0 if live else None)


def _delay(stats, value, margin):
    lo, hi = value-margin, value+margin
    if not stats['n']:
        stats['min_lower'], stats['max_upper'] = lo, hi
    stats['n'] += 1
    stats['min_lower'] = min(stats['min_lower'], lo)
    stats['max_upper'] = max(stats['max_upper'], hi)
    stats['sum_lower'] += lo
    stats['sum_upper'] += hi


def _timing(span, row, answer, app, expires, margin):
    """Classify a correct singleton and bound the first applicable decision.

    An application may be proved before use but after the onset budget.
    Its measured delay still matters. A late receipt alone can prove lateness.
    """
    start, end = span[:2]
    arrival, applied = answer['arrival'], app.get('applied')
    last = applied if applied is not None else arrival
    if last is None:
        return 'timing_unknown', None
    limits = (end, row['finish'], row['valid_until'], expires)
    low, high = app.get('use_low'), app.get('use_high')
    valid = (arrival is not None and applied is not None and
             row['at']+margin < arrival and arrival+margin < applied and
             all(t is not None and applied+margin < t for t in (*limits, low)))
    delay = applied-start if valid else None
    # The onset precedes the request. This stricter budget implies the
    # request-relative budget, but a delayed request does not reset the clock.
    if valid and delay+margin < clock.LIMIT:
        return 'timely', delay
    if any(t is not None and last-margin >= t
           for t in (*limits, high, start+clock.LIMIT)):
        return 'late', delay
    return 'timing_unknown', delay


def _lifetime(raw):
    stream = BytesIO(raw)
    expires = defaultdict(list)
    for line, _ in zip(stream, stream, strict=True):
        # Both full and reduced call formats carry this field in an assignment.
        # Post-issue confirmations are not evidence at issue.
        for proof in original._parse(line)['assignments']:
            expires[proof['request']].append(proof['expires'])
    return expires


def _episode(span, requests, answers, apps, expires, margin, live):
    start, end, _, q = span
    resolved = right = excluded = False
    states = set()
    first = None
    for row in requests:
        if row['at']-start <= margin or end-row['at'] <= margin:
            continue
        resolved = True
        key = row['request']
        ans = answers.get(key)
        if not ans or not ans['bound'] or any(ans[k] != row[k] for k in clock.COMMON):
            continue
        if not ans['mask'] & (1 << q):
            excluded = True
        if ans['mask'] != 1 << q:
            continue
        right = True
        if live:
            proof, = expires[key]
            state, delay = _timing(span,row,ans,apps.get(key,{}),proof,margin)
            states.add(state)
            if delay is not None and (first is None or delay < first):
                first = delay
    # A proven hit suffices. All correct attempts must be proved late for
    # the episode to count as late rather than timing_unknown.
    result = ('timely' if 'timely' in states else 'timing_unknown' if 'timing_unknown' in states
              else 'late' if states else None)
    return dict(no_requests=not requests, no_resolved_requests=not resolved,
                any_right=right, any_excluded=excluded, result=result, first=first)


def _add(cell, value, margin):
    cell['n'] += 1
    for name in ('no_requests','no_resolved_requests','any_right','any_excluded'):
        cell[name] += int(value[name])
    if value['result'] is not None:
        cell[value['result']] += 1
    if value['first'] is not None:
        _delay(cell['first_delay_ns'],value['first'],margin)


def _link(cell, prev, curr, live):
    cell['n'] += 1
    cell['both_right'] += int(prev['any_right'] and curr['any_right'])
    cell['no_request_either'] += int(prev['no_requests'] or curr['no_requests'])
    cell['no_resolved_either'] += int(prev['no_resolved_requests'] or curr['no_resolved_requests'])
    if live:
        cell['both_timely'] += int(prev['result']==curr['result']=='timely')
        cell['new_timely'] += int(curr['result']=='timely')


def summarize(data, u, original_clock):
    """Aggregate already validated bytes. original_clock must be a boolean."""
    if type(original_clock) is not bool or not clock._ns(u):
        raise ValueError('invalid clock settings')
    live = original_clock
    margin = 2*u
    masks, receipts, roster, spans = (original._rows(data[f]) for f in original.FILES)
    answers = {a['request']:a for a in original._join(masks,receipts)}
    apps = {a['request']:a for a in original._rows(data['applications'])} if live else {}
    expires = _lifetime(data['stream']) if live else {}
    index = clock._index(spans)
    groups = defaultdict(list)
    out = dict(clock='original' if live else 'replay', unknown_intervals=0, gaps=0,
               version_changes=0, unresolved_requests=0, total=_cell(live),
               phases={f'q{q}':_cell(live) for q in range(6)},
               transitions=_edge(live), edges={})
    for row in roster:
        task = row['session'],row['task']
        starts, series = index.get(task,((),()))
        at = row['at']
        pos = bisect_right(starts,at)-1
        if pos >= 0 and series[pos][2]==row['version'] and at < series[pos][1]:
            groups[task,pos].append(row)
        if clock._resolve(index,row,at,margin) is None:
            out['unresolved_requests'] += 1

    for task, (_, series) in index.items():
        prev = None
        for pos,span in enumerate(series):
            start, _, version, q = span
            if pos:
                _, old_end, old_version, old_phase = series[pos-1]
                gap = start != old_end
                changed = version != old_version
                out['gaps'] += int(gap)
                out['version_changes'] += int(changed)
                if gap or changed:
                    prev = None
            if q is None:
                out['unknown_intervals'] += 1
                prev = None
                continue
            value = _episode(span,groups.get((task,pos),()),answers,apps,expires,margin,live)
            _add(out['total'],value,margin)
            _add(out['phases'][f'q{q}'],value,margin)
            if prev is not None:
                name = f'q{old_phase}->q{q}'
                edge = out['edges'].setdefault(name,_edge(live))
                _link(out['transitions'],prev,value,live)
                _link(edge,prev,value,live)
            prev = value
    return out
