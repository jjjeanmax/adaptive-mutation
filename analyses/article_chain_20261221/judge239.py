"""Passive scoring of sealed forecasts against separate reference and use logs.

The caller verifies the capture and exact forecast replay before unblinding.
This module returns counts only. See JUDGE239.md for units and denominators.
"""
from bisect import bisect_right
from collections import defaultdict
import json
import re


LIMIT_NS = 250_000_000
REQUEST = ('at', 'method', 'service')
SIGNATURE = ('method', 'service', 'object')
UNBOUND = ('absent', 'conflict', 'late', 'ended')


def _require(ok):
    if not ok:
        raise ValueError('invalid evaluation record')


def _schema(row, fields):
    _require(type(row) is dict and row.keys() == set(fields.split()))


def _id(value):
    _require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', value))
    return value


def _number(value, minimum=0):
    _require(type(value) is int and value >= minimum)
    return value


def _request(row):
    _number(row['service'])
    _require(row['method'] in ('GET', 'POST'))


def _validate(plan):
    _schema(plan, 'clock uncertainty_ns pairs')
    _require(plan['clock'] in ('original', 'replay') and type(plan['pairs']) is list)
    _number(plan['uncertainty_ns'])
    seen = set()
    for pair in plan['pairs']:
        _schema(pair, 'case service method object regular incident')
        _id(pair['case'])
        _id(pair['object'])
        _request(pair)
        for side in ('regular', 'incident'):
            key = pair[side]
            _require(type(key) is list and len(key) == 2)
            key = tuple(map(_id, key))
            _require(key not in seen)
            seen.add(key)


def _records(rows, kind):
    fields = {
        'operations': 'session token task version attempt at end method service object',
        'forecasts': 'session token at method service task version attempt main fixed binding',
        'applications': 'session token main received used',
    }
    _require(type(rows) is list)
    result = {}
    for row in rows:
        _schema(row, fields[kind])
        key = _id(row['session']), _id(row['token'])
        _require(key not in result)
        result[key] = row
        if kind != 'operations':
            _require(_number(row['main'], 1) <= 63)
        if kind == 'applications':
            _number(row['received'])
            _number(row['used'])
            continue
        _request(row)
        _number(row['at'])
        if kind == 'forecasts':
            _require(_number(row['fixed'], 1) <= 63)
            if row['binding'] != 'source':
                _require(row['binding'] in UNBOUND and
                         row['task'] is row['version'] is row['attempt'] is None)
                continue
        else:
            _id(row['object'])
            if row['end'] is not None:
                _require(_number(row['end']) > row['at'])
        _id(row['task'])
        _id(row['attempt'])
        _number(row['version'], 1)
    return result


def _intervals(rows):
    _require(type(rows) is list)
    groups = defaultdict(list)
    for row in rows:
        _schema(row, 'session task version begin end phase case autonomous')
        scope = _id(row['session']), _id(row['task'])
        _number(row['version'], 1)
        _require(_number(row['begin']) < _number(row['end']))
        _require(_number(row['phase']) <= 5 and type(row['autonomous']) is bool)
        _require((row['case'] is None) == (row['phase'] == 0))
        if row['case'] is not None:
            _id(row['case'])
        groups[scope].append(row)

    index = {}
    for scope, group in groups.items():
        spans = []
        for row in sorted(group, key=lambda x: x['begin']):
            if spans:
                prev = spans[-1]
                _require(prev['end'] <= row['begin'])
                if prev['end'] == row['begin'] and all(
                        prev[k] == row[k] for k in ('phase', 'version', 'case', 'autonomous')):
                    prev['end'] = row['end']
                    continue
            spans.append(row.copy())
        index[scope] = [r['begin'] for r in spans], spans
    return index


def _cell(fields, timed, live):
    return dict.fromkeys(fields.split(), 0) | dict.fromkeys(timed.split(), 0 if live else None)


def _operation_cell(live):
    return _cell('n no_interval boundary missing request_mismatch binding_mismatch '
                 'absent conflict late ended right linked_right excluded wrong_singleton '
                 'ambiguous fixed_right fixed_excluded main_only_right fixed_only_right',
                 'missing_application application_mismatch order_unproven '
                 'missing_operation_end operation_deadline_unproven '
                 'binding_deadline_unproven '
                 'deadline_unproven timely_right timely_linked_right', live)


def _score(op, span, ans, app, margin, live, valid_until):
    """Count the mask on its own and then require the independent binding too."""
    at = op['at']
    boundary = span is not None and min(at - span['begin'], span['end'] - at) <= margin
    mismatch = ans is not None and any(ans[k] != op[k] for k in REQUEST)
    bound = ans is not None and ans['binding'] == 'source'
    wrong_task = bound and any(ans[k] != op[k] for k in ('task', 'version', 'attempt'))
    resolved = span is not None and not boundary
    usable = resolved and ans is not None and not mismatch
    truth = 1 << span['phase'] if resolved else 0
    right = usable and ans['main'] == truth
    linked = right and bound and not wrong_task
    fixed = usable and ans['fixed'] == truth
    singleton = usable and ans['main'].bit_count() == 1
    flags = dict(n=True, no_interval=span is None, boundary=boundary,
                 missing=ans is None, request_mismatch=mismatch, binding_mismatch=wrong_task,
                 right=right, linked_right=linked, excluded=usable and not (ans['main'] & truth),
                 wrong_singleton=singleton and not right, ambiguous=usable and not singleton,
                 fixed_right=fixed, fixed_excluded=usable and not (ans['fixed'] & truth),
                 main_only_right=right and not fixed, fixed_only_right=fixed and not right)
    if ans and not bound:
        flags[ans['binding']] = True
    if live:
        bad_app = app is not None and (ans is None or app['main'] != ans['main'])
        bad_order = app is not None and (at + margin >= app['received'] or
                                         app['received'] + margin >= app['used'])
        overdue = app is not None and (span is None or
            app['used'] + margin >= min(span['end'], at + LIMIT_NS))
        missing_end = op['end'] is None
        op_overdue = app is not None and not missing_end and app['used'] + margin >= op['end']
        binding_unproven = False
        if bound and valid_until is not None:
            limit = valid_until.get((op['session'], op['token']))
            binding_unproven = limit is None or app is None or app['used'] + margin >= limit
        timely = app is not None and not (bad_app or bad_order or overdue or missing_end or op_overdue)
        flags.update(missing_application=app is None, application_mismatch=bad_app,
                     missing_operation_end=missing_end, operation_deadline_unproven=op_overdue,
                     binding_deadline_unproven=binding_unproven,
                     order_unproven=bad_order, deadline_unproven=overdue,
                     timely_right=timely and right,
                     timely_linked_right=timely and linked and not binding_unproven)
    return flags


def _add(cell, flags):
    for name, value in flags.items():
        cell[name] += int(value)


def _pairs(plan, rows, labels, scores, live):
    result = _cell('n missing_reference signature_mismatch unresolved role_mismatch '
                   'both_right both_linked_right', 'both_timely_right both_timely_linked_right', live)
    for pair in plan['pairs']:
        result['n'] += 1
        keys = [tuple(pair[k]) for k in ('regular', 'incident')]
        if any(k not in rows for k in keys):
            result['missing_reference'] += 1
        elif any(rows[k][f] != pair[f] for k in keys for f in SIGNATURE):
            result['signature_mismatch'] += 1
        elif any(labels[k] is None or scores[k]['boundary'] for k in keys):
            result['unresolved'] += 1
        elif labels[keys[0]]['phase'] != 0 or labels[keys[1]]['case'] != pair['case']:
            result['role_mismatch'] += 1
        else:
            for field in ('right', 'linked_right', 'timely_right', 'timely_linked_right'):
                if result['both_' + field] is not None:
                    result['both_' + field] += int(all(scores[k][field] for k in keys))
    return result


def _transition_cell(live):
    return _cell('n no_requests no_previous_requests competing_first first_right '
                 'first_linked_right both_linked_right',
                 'first_timely_right first_timely_linked_right both_timely_linked_right', live)


def _transition(current, previous, begin, rows, apps, scores, margin, live):
    # A clock tie, including uncertainty, cannot be broken by input order or ID.
    def edge(keys, pick):
        t = pick(rows[k]['at'] for k in keys)
        return [k for k in keys if abs(rows[k]['at'] - t) <= margin]

    first = edge(current, min) if current else []
    last = edge(previous, max) if previous else []

    def hit(keys, field):
        return bool(keys) and all(scores[k][field] for k in keys)

    linked = hit(first, 'linked_right')
    flags = dict(n=True, no_requests=not current, no_previous_requests=not previous,
                 competing_first=len(first) > 1, first_right=hit(first, 'right'),
                 first_linked_right=linked, both_linked_right=linked and hit(last, 'linked_right'))
    if live:
        fast = hit(first, 'timely_right') and all(
            apps[k]['used'] + margin < begin + LIMIT_NS for k in first)
        first_valid = fast and hit(first, 'timely_linked_right')
        flags.update(first_timely_right=fast, first_timely_linked_right=first_valid,
                     both_timely_linked_right=first_valid and hit(last, 'timely_linked_right'))
    return flags

def _episodes(index, groups, rows, apps, scores, margin, live):
    intervals = _cell('n no_requests gaps version_changes any_right any_linked_right',
                      'any_timely_linked_right', live)
    transitions = _transition_cell(live)
    edges = {}
    for scope, (_, spans) in index.items():
        prev = None
        for i, span in enumerate(spans):
            keys = groups.get((scope, i), ())
            intervals['n'] += 1
            intervals['no_requests'] += int(not keys)
            for field in ('right', 'linked_right', 'timely_linked_right'):
                if intervals['any_' + field] is not None:
                    intervals['any_' + field] += int(any(scores[k][field] for k in keys))
            if prev is not None:
                gap = span['begin'] != prev['end']
                changed = span['version'] != prev['version']
                intervals['gaps'] += int(gap)
                intervals['version_changes'] += int(changed)
                if not gap and not changed and span['phase'] != prev['phase']:
                    name = f"q{prev['phase']}->q{span['phase']}"
                    previous = groups.get((scope, i - 1), ())
                    counts = _transition(keys, previous, span['begin'], rows, apps,
                                         scores, margin, live)
                    _add(transitions, counts)
                    _add(edges.setdefault(name, _transition_cell(live)), counts)
            prev = span
    return intervals, transitions, edges


def _threshold(cell, field):
    n = cell['n']
    if not n or cell[field] is None:
        return None
    return 5 * cell[field] >= 4 * n and 20 * cell['excluded'] <= n


def _delay(rows, apps, scores):
    """Include delayed uses, even if they missed the phase or request deadline."""
    delays = [apps[k]['used'] - rows[k]['at'] for k, s in scores.items()
              if s['linked_right'] and not (s['missing_application'] or
                  s['application_mismatch'] or s['order_unproven'])]
    return dict(n=len(delays), minimum=min(delays, default=None),
                maximum=max(delays, default=None), total=sum(delays))


def audit(plan, forecasts, reference, applications, *, valid_until=None):
    """Check independent rows. Never expose identifiers, raw timestamps or labels per row."""
    _validate(plan)
    if valid_until is not None:
        _require(type(valid_until) is dict)
        for key, limit in valid_until.items():
            _require(type(key) is tuple and len(key) == 2)
            _id(key[0])
            _id(key[1])
            _number(limit)
    live = plan['clock'] == 'original'
    margin = 2 * plan['uncertainty_ns']
    _schema(reference, 'intervals operations')
    index = _intervals(reference['intervals'])
    rows = _records(reference['operations'], 'operations')
    predictions = _records(forecasts, 'forecasts')
    apps = _records(applications, 'applications')
    _require(live or not apps)

    total = _operation_cell(live)
    phases = {f'q{q}': _operation_cell(live) for q in range(6)}
    cases = {}
    autonomous = _operation_cell(live)
    for _, spans in index.values():
        for span in spans:
            if span['case'] is not None and span['case'] not in cases:
                cases[span['case']] = _operation_cell(live)

    labels, scores = {}, {}
    groups = defaultdict(list)
    for key, op in rows.items():
        scope = op['session'], op['task']
        starts, spans = index.get(scope, ((), ()))
        i = bisect_right(starts, op['at']) - 1
        span = None
        if i >= 0 and op['at'] < spans[i]['end'] and op['version'] == spans[i]['version']:
            span = spans[i]
            groups[scope, i].append(key)
        labels[key] = span
        flags = _score(op, span, predictions.get(key), apps.get(key), margin, live, valid_until)
        scores[key] = flags
        _add(total, flags)
        if span is not None:
            _add(phases[f"q{span['phase']}"], flags)
            if span['case'] is not None:
                _add(cases[span['case']], flags)
                if span['autonomous']:
                    _add(autonomous, flags)

    pairs = _pairs(plan, rows, labels, scores, live)
    intervals, transitions, edges = _episodes(index, groups, rows, apps, scores, margin, live)
    extra_predictions = len(predictions.keys() - rows.keys())
    extra_apps = len(apps.keys() - rows.keys())
    for cell in phases.values():
        cell['mask_thresholds_met'] = _threshold(cell, 'timely_right')
        cell['numeric_thresholds_met'] = _threshold(cell, 'timely_linked_right')

    def combined(field):
        if (total['no_interval'] or pairs['missing_reference'] or extra_predictions or extra_apps or
                any(cell[field] is None for cell in phases.values())):
            return None
        return all(cell[field] for cell in phases.values())

    return dict(clock=plan['clock'], uncertainty_ns=plan['uncertainty_ns'],
                binding_deadlines_checked=live and valid_until is not None,
                total=total, phases=phases, pairs=pairs, transitions=transitions,
                linked_delay_ns=_delay(rows, apps, scores) if live else None,
                intervals=intervals, edges=edges, autonomous_incidents=autonomous,
                case_results=sorted(cases.values(), key=lambda c: json.dumps(c, sort_keys=True)),
                extra_forecasts=extra_predictions, extra_applications=extra_apps if live else None,
                mask_thresholds_met=combined('mask_thresholds_met'),
                numeric_thresholds_met=combined('numeric_thresholds_met'),
                provenance_verified=False, corporate_validation=None, readiness=None)
