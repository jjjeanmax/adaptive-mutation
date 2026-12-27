"""Additional independent attempt and autonomy diagnostics. See JUDGE240.md.

Version 239 remains the control. This module reads no paths and emits no
individual identifiers. A numerical threshold is not a provenance check.
"""
from bisect import bisect_right
from collections import defaultdict

import judge239 as base


def _attempt(row):
    return row['session'], row['task'], row['version'], row['attempt']


def _starts(raw):
    base._require(type(raw) is list)
    result = {}
    for row in raw:
        base._schema(row, 'session task version attempt begin end')
        for field in ('session', 'task', 'attempt'):
            base._id(row[field])
        base._number(row['version'], 1)
        begin = base._number(row['begin'])
        if row['end'] is not None:
            base._require(base._number(row['end']) > begin)
        key = _attempt(row)
        base._require(key not in result)
        result[key] = row
    return result


def _eligible(span):
    return span is not None and (span['phase'] == 0 or span['autonomous'])


def _locate(index, event, at):
    scope = event['session'], event['task']
    times, spans = index.get(scope, ((), ()))
    i = bisect_right(times, at) - 1
    if i < 0 or spans[i]['version'] != event['version'] or at >= spans[i]['end']:
        return None, None
    return (scope, i), spans[i]


def _covered(index, attempt):
    """Check all nominal phase windows, including periods without operations."""
    begin, end = attempt['begin'], attempt['end']
    if end is None:
        return False
    where, span = _locate(index, attempt, begin)
    if span is None:
        return False
    scope, pos = where
    spans = index[scope][1]
    while span['end'] < end:
        pos += 1
        if (pos == len(spans) or spans[pos]['begin'] != span['end'] or
                spans[pos]['version'] != attempt['version']):
            return False
        span = spans[pos]
    return True


def _fits(op, start, margin):
    """The operation may finish with its attempt. Use must precede both ends."""
    if start is None:
        return 'missing_start'
    if op['at'] < start['begin'] or (start['end'] is not None and
            (op['at'] >= start['end'] or op['end'] is not None and op['end'] > start['end'])):
        return 'outside_attempt'
    if start['end'] is None or op['end'] is None:
        return 'missing_end'
    if (op['at'] <= start['begin'] + margin or op['at'] + margin >= start['end'] or
            op['end'] + margin > start['end']):
        return 'attempt_boundary'
    return 'verified'


def _end_checks(rows, starts, apps, margin):
    out = dict(n=0, missing_application=0, any_at_or_after=0, any_proven_at_or_after=0)
    for name in ('operation', 'attempt'):
        out[name] = dict(unknown=0, before=0, uncertain=0, at_or_after=0, proven_at_or_after=0)
    for k, op in rows.items():
        app = apps.get(k)
        if app is None:
            out['missing_application'] += 1
            continue
        out['n'] += 1
        used = app['used']
        observed = proven = False
        for kind, end in (('operation', op['end']),
                          ('attempt', starts.get(_attempt(op), {}).get('end'))):
            cell = out[kind]
            if end is None:
                cell['unknown'] += 1
                continue
            if used >= end:
                observed = True
                cell['at_or_after'] += 1
            if used - margin >= end:
                proven = True
                cell['proven_at_or_after'] += 1
            elif used + margin < end:
                cell['before'] += 1
            else:
                cell['uncertain'] += 1
        out['any_at_or_after'] += int(observed)
        out['any_proven_at_or_after'] += int(proven)
    return out


def _first(starts, groups, rows, index, labels, scores, apps, margin, timed):
    """The first recorded group is fixed before checking any prediction."""
    out = base._cell('n no_requests competing_first unlabelled outside_sample '
                     'eligible linked_right', 'timely_linked_right', timed)
    for key, start in starts.items():
        out['n'] += 1
        keys = groups.get(key, ())
        if not keys:
            out['no_requests'] += 1
            _, initial = _locate(index, start, start['begin'])
            if initial is None:
                out['unlabelled'] += 1
            else:
                out['eligible' if _eligible(initial) else 'outside_sample'] += 1
            continue
        t = min(rows[k]['at'] for k in keys)
        first = [k for k in keys if rows[k]['at'] <= t + margin]
        out['competing_first'] += int(len(first) > 1)
        if any(labels[k] is None for k in first):
            out['unlabelled'] += 1
            continue
        if not all(_eligible(labels[k]) for k in first):
            out['outside_sample'] += 1
            continue
        out['eligible'] += 1
        out['linked_right'] += int(all(scores[k]['linked_right'] for k in first))
        if timed:
            out['timely_linked_right'] += int(all(
                scores[k]['timely_linked_right'] and
                apps[k]['used'] + margin < start['begin'] + base.LIMIT_NS for k in first))
    return out


def _edges(index, groups, rows, apps, scores, coverage, margin, timed):
    total = base._transition_cell(timed)
    edges = {}
    for scope, (_, spans) in index.items():
        for i, span in enumerate(spans):
            if not _eligible(span):
                continue
            current = groups.get((scope, i), ())
            coverage['eligible_windows'] += 1
            coverage['windows_without_requests'] += int(not current)
            if not i:
                continue
            prev = spans[i-1]
            if (not _eligible(prev) or prev['version'] != span['version'] or
                    prev['end'] != span['begin'] or prev['phase'] == span['phase']):
                continue
            if prev['case'] and span['case'] and prev['case'] != span['case']:
                coverage['case_changes'] += 1
                continue
            previous = groups.get((scope, i-1), ())
            counts = base._transition(current, previous, span['begin'], rows, apps,
                                      scores, margin, timed)
            name = f"q{prev['phase']}->q{span['phase']}"
            base._add(total, counts)
            base._add(edges.setdefault(name, base._transition_cell(timed)), counts)
    return total, edges


def audit(plan, forecasts, reference, applications, *, valid_until=None):
    """Preserve all control metrics, including its broader operation denominator."""
    base._schema(reference, 'intervals operations starts')
    starts = _starts(reference['starts'])
    original = {k: reference[k] for k in ('intervals', 'operations')}
    out = base.audit(plan, forecasts, original, applications, valid_until=valid_until)
    margin = 2 * plan['uncertainty_ns']
    live = plan['clock'] == 'original'
    timed = live and valid_until is not None
    index = base._intervals(reference['intervals'])
    rows = {(r['session'], r['token']): r for r in reference['operations']}
    pred = {(r['session'], r['token']): r for r in forecasts}
    apps = {(r['session'], r['token']): r for r in applications}

    selected = {f'q{i}': base._cell('n linked_right excluded', 'timely_linked_right', timed)
                for i in range(6)}
    coverage = dict(attempts=len(starts), open_attempts=0, incomplete_labels=0,
                    no_requests=0, eligible_windows=0, windows_without_requests=0,
                    missing_start=0, outside_attempt=0, missing_end=0, attempt_boundary=0,
                    verified=0, case_changes=0, mixed_cases=0)
    roles = defaultdict(set)
    for _, spans in index.values():
        for span in spans:
            if span['case'] is not None:
                roles[span['case']].add(span['autonomous'])
    coverage['mixed_cases'] = sum(len(v) > 1 for v in roles.values())
    case_count = sum(v == {True} for v in roles.values())
    by_attempt, by_window = defaultdict(list), defaultdict(list)
    labels, scores = {}, {}
    for k, op in rows.items():
        position, span = _locate(index, op, op['at'])
        labels[k] = span
        if span is not None:
            by_window[position].append(k)
        owner = _attempt(op)
        by_attempt[owner].append(k)
        start = starts.get(owner)
        status = _fits(op, start, margin)
        coverage[status] += 1
        flags = base._score(op, span, pred.get(k), apps.get(k), margin, timed, valid_until)
        flags['linked_right'] &= status == 'verified'
        if timed:
            flags['timely_linked_right'] &= (status == 'verified' and k in apps and
                                            apps[k]['used'] + margin < start['end'])
        scores[k] = flags
        if _eligible(span):
            cell = selected[f"q{span['phase']}"]
            base._add(cell, {name: flags[name] for name, value in cell.items() if value is not None})

    for key, start in starts.items():
        coverage['no_requests'] += int(not by_attempt.get(key))
        if start['end'] is None:
            coverage['open_attempts'] += 1
        elif not _covered(index, start):
            coverage['incomplete_labels'] += 1

    first = _first(starts, by_attempt, rows, index, labels, scores, apps, margin, timed)
    transitions, edges = _edges(index, by_window, rows, apps, scores, coverage, margin, timed)
    for cell in selected.values():
        cell['numeric_thresholds_met'] = base._threshold(cell, 'timely_linked_right')
    complete = (timed and out['numeric_thresholds_met'] is not None and
                not any(coverage[k] for k in (
                    'open_attempts', 'incomplete_labels', 'no_requests', 'windows_without_requests',
                    'missing_start', 'outside_attempt', 'missing_end', 'mixed_cases')) and
                all(cell['numeric_thresholds_met'] is not None for cell in selected.values()))
    out.update(autonomous_phases=selected, autonomous_case_count=case_count,
               autonomous_thresholds_met=(all(c['numeric_thresholds_met'] for c in selected.values())
                                          if complete else None),
               first_attempts=first, autonomous_transitions=transitions, autonomous_edges=edges,
               attempt_coverage=coverage, end_checks=_end_checks(rows, starts, apps, margin)
               if live else None)
    return out
