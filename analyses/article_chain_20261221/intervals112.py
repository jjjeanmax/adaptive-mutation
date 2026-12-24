"""Holder-only interval diagnostics on the four sealed 105 or 107 artifacts."""
import argparse
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import external105 as ex


OUTCOMES = ('no_cut_possible', 'end_cut_only', 'source_lost',
            'no_singleton', 'wrong_singletons', 'correct_unconfirmed',
            'correct_out_of_time', 'onset_possible_only', 'onset_lower')


def _cell():
    cell = ex._counts(
        'n no_cut_possible cut_possible_only no_interior_cut_possible interior_cut_possible_only '
        'reaches_horizon_lower reaches_horizon_upper truncated_lower truncated_upper '
        'deadline_censored_lower deadline_censored_upper '
        'request_lower request_upper onset_lower onset_upper '
        'known_cuts observed empty_window recovering missing_source missing_source_at_issue '
        'wrong_at_cut unknown_at_cut correct_at_cut missing_receipt receipt_boundary '
        'receipt_absent receipt_beyond correct_at_receipt wrong_at_receipt unknown_at_receipt')
    cell.update(dict.fromkeys(OUTCOMES, 0))
    return cell


def _group():
    return dict(tasks=0, tasks_without_known_interval=0, references=0, unlabelled=0,
                outside=0, requests=0, cut_boundary=0, cut_absent=0,
                receipt_boundary=0, receipt_absent=0, receipt_beyond=0, missing_receipts=0,
                phases=[_cell() for _ in range(6)], transitions={},
                possible_only=[_cell() for _ in range(6)], possible_transitions={})


def _covers(start, stop, windows):
    """Do the closed integer start-time windows jointly cover [start, stop]?"""
    for left, right in sorted(windows):
        if left > start:
            return False
        start = max(start, right + 1)
        if start > stop:
            return True
    return False


def _interval(row, horizon, stream, calls, times, sources, incoming):
    """One labelled episode, irrespective of how many requests fell in it."""
    sl = row['start_ns'] - row['start_error_ns']
    start_max = row['start_ns'] + row['start_error_ns']
    el = row['stop_ns'] - row['stop_error_ns']
    eh = row['stop_ns'] + row['stop_error_ns']
    q = row['phase']
    out = _cell()
    out.update(incoming)
    out['n'] = 1
    # Possible-only episodes are reported separately, conditional on beginning
    # before the horizon. Never assume a transition right at the final tick.
    sh = min(start_max, horizon - 1)
    first = max(ex.FIRST, sl // ex.STEP + 1)
    sure = max(ex.FIRST, sh // ex.STEP + 1)
    latest = min(eh, horizon)
    earliest = min(el, horizon)
    out['no_cut_possible'] = int(first * ex.STEP > latest)
    out['cut_possible_only'] = int(first * ex.STEP <= latest and sure * ex.STEP > earliest)
    out['no_interior_cut_possible'] = int(first * ex.STEP >= latest)
    out['interior_cut_possible_only'] = int(first * ex.STEP < latest and sure * ex.STEP >= earliest)
    for bound, start, end in (('lower', sl, el), ('upper', sh, eh)):
        out['reaches_horizon_' + bound] = int(end >= horizon)
        out['truncated_' + bound] = int(end > horizon)
        out['deadline_censored_' + bound] = int(end > horizon and start + ex.LIMIT >= horizon)

    windows = []
    # Highest reached stage among potentially timely cuts, regardless of
    # when packets were issued or if a receiver record ultimately exists.
    stage = 0 if out['no_cut_possible'] else 1
    for request in range(first, latest // ex.STEP + 1):
        t = request * ex.STEP
        ref = (*stream, request)
        packet, (_, answer, _) = calls[ref]
        arrival = times.get(ref)
        # Unique left-limit assignment, including the cut exactly at the end.
        if start_max < t <= earliest:
            out['known_cuts'] += 1
            out[sources[request]] += 1
            out['missing_source_at_issue'] += int(packet['source'] == 'missing_source')
            out[_verdict(q, answer) + '_at_cut'] += 1
            if arrival is None:
                out['missing_receipt'] += 1
            elif type(arrival[2]) is str:
                out['receipt_' + arrival[2]] += 1
        if t < latest and t <= sh + ex.LIMIT:
            stage = max(stage, _stage(packet, answer, q, arrival))
        if answer != q or arrival is None:
            continue
        lo, hi, _ = arrival
        # The receipt must belong to this episode, even on a return to q.
        if lo < latest and lo <= t + ex.LIMIT:
            out['request_upper'] = 1
            if max(sl, lo - ex.LIMIT) <= min(sh, t - 1):
                out['onset_upper'] = 1
        if hi < earliest and hi <= t + ex.LIMIT:
            if sh < t:
                out['request_lower'] = 1
            left, right = max(sl, hi - ex.LIMIT), min(sh, t - 1)
            if left <= right:
                windows.append((left, right))
    # A different answer can cover each possible start. Testing one packet
    # against both extremes would undercount guaranteed detections.
    out['onset_lower'] = int(_covers(sl, sh, windows))
    if out['onset_upper']:
        stage = 7 + out['onset_lower']
    out[OUTCOMES[stage]] = 1
    for key in ('lower', 'upper'):
        ex.require(out['onset_' + key] <= out['request_' + key], 'deadline accounting')
    ex.require(out['onset_lower'] <= out['onset_upper'] and
               out['request_lower'] <= out['request_upper'], 'clock bounds')
    return out


def _stage(packet, answer, q, arrival):
    if packet['source'] == 'missing_source':
        return 2
    if answer == ex.UNKNOWN:
        return 3
    if answer != q:
        return 4
    return 5 if arrival is None else 6


def _verdict(target, answer):
    return 'unknown' if answer == ex.UNKNOWN else 'correct' if answer == target else 'wrong'


def _task(targets, spans, stream, calls, times, sources):
    """Count arrivals by their destination interval, including stale replies."""
    stats = Counter(tasks=1, references=len(spans.rows))
    incoming = [Counter() for _ in spans.rows]
    local = {}
    for request in sources:
        ref = (*stream, request)
        stats['requests'] += 1
        label = spans.at_cut(request * ex.STEP)[0]
        if type(label) is str:
            stats['cut_' + label] += 1
        if ref not in times:
            stats['missing_receipts'] += 1
            continue
        lo, hi = times[ref]
        phase = spans.at_receipt(lo, hi)
        local[ref] = lo, hi, phase
        if type(phase) is str:
            stats['receipt_' + phase] += 1
        else:
            dest = bisect_right(spans.ends, lo)
            incoming[dest][_verdict(phase, calls[ref][1][1]) + '_at_receipt'] += 1

    known = 0
    prev = None
    for i, row in enumerate(spans.rows):
        q = row['phase']
        if row['start_ns'] - row['start_error_ns'] >= spans.end:
            stats['outside'] += 1
            continue
        if q is None:
            stats['unlabelled'] += 1
            prev = None
            continue
        maybe = row['start_ns'] + row['start_error_ns'] >= spans.end
        known += int(not maybe)
        phases, transitions = (('possible_only', 'possible_transitions') if maybe
                               else ('phases', 'transitions'))
        values = _interval(row, spans.end, stream, calls, local, sources, incoming[i])
        for target in targets:
            cells = [target[phases][q]]
            if prev is not None:
                key = f'q{prev}->q{q}'
                cells.append(target[transitions].setdefault(key, _cell()))
            for cell in cells:
                for k, count in values.items():
                    cell[k] += count
        prev = q
    stats['tasks_without_known_interval'] = int(not known)
    for target in targets:
        for k, count in stats.items():
            target[k] += count


def _audit(group):
    cells = group['phases'] + group['possible_only']
    def total(*keys):
        return sum(c[k] for c in cells for k in keys)
    ex.require(group['references'] == total('n') + group['unlabelled'] + group['outside'],
               'interval accounting')
    ex.require(group['requests'] == total('known_cuts') + group['cut_boundary'] + group['cut_absent'],
               'cut accounting')
    ex.require(total('n') == total(*OUTCOMES), 'episode accounting')
    ex.require(total('known_cuts') == total('observed', 'empty_window', 'recovering', 'missing_source')
               == total('correct_at_cut', 'wrong_at_cut', 'unknown_at_cut'), 'source accounting')
    ex.require(group['requests'] == total('correct_at_receipt', 'wrong_at_receipt', 'unknown_at_receipt')
               + group['missing_receipts'] + group['receipt_boundary'] + group['receipt_absent']
               + group['receipt_beyond'], 'receipt accounting')


def score(plan_bytes, pin, answers_bytes, sealed, labels_bytes, labels_pin,
          receipts_bytes, receipts_pin):
    """Use exactly the 105/107 parsers and eligibility filter, without predictors."""
    plan, counts = ex.decode_plan(plan_bytes, pin)
    modes = ex.CONTRACTS[plan['version']]
    predictions, calls = ex._predictions(plan, counts, pin, answers_bytes, sealed)
    clock, observer, times = ex._delivery(plan, receipts_bytes, receipts_pin, pin, sealed, calls)
    origin, tasks = ex._labels(plan, labels_bytes, labels_pin, pin, counts)
    groups = {name: {m: _group() for m in modes}
              for name in ('all', 'routine', 'autonomous_incident')}
    sources = {ids: {} for ids in counts}
    for row in predictions['rows']:
        # _predictions has already checked source agreement across modes.
        if row['mode'] == modes[0]:
            sources[ex._key(row)][row['tick']] = row['source']
    for ids, (meta, spans) in tasks.items():
        candidate = ex._candidate(meta, origin, clock, observer)
        for mode in modes:
            targets = [groups['all'][mode]]
            if candidate:
                targets.append(groups[candidate][mode])
            _task(targets, spans, (ids, mode), calls, times, sources[ids])
    for group in groups.values():
        for result in group.values():
            _audit(result)
    return dict(version='intervals112/1', plan_version=plan['version'], status='descriptive_only',
                origin=origin, clock=clock, observer_record_supplied=observer is not None,
                plan_sha256=pin, answers_sha256=sealed, labels_sha256=labels_pin,
                receipts_sha256=receipts_pin, models=plan['models'], task_count=len(counts),
                requests_per_mode=len(calls)//len(modes), all=groups.pop('all'),
                external_candidates=groups)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    names = ('plan', 'answers', 'labels', 'receipts')
    for name in names:
        cli.add_argument(name, type=Path)
        cli.add_argument(name + '_sha256')
    args = cli.parse_args()
    values = []
    for name in names:
        values.extend((getattr(args, name).read_bytes(), getattr(args, name + '_sha256')))
    print(json.dumps(score(*values), sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
