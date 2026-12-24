"""Retrospective r06 diagnostics only. No model fit or label sent to an estimator.

The grouping boundary comes from independent scoring of an already saved response.
A dictionary match is evidence of a familiar pattern, never task attribution.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure94 as worker
from audit91 import DIGEST
from score94 import START, STEP, MODES, read, require, schedule, reference, HORIZON, verdict
from phase_gaps import Routine
from phase_observations import observe
from phase_order import _code, _groups
from phase_replay.replay import runs, ARCHIVES

NS = 1_000_000_000
DETAIL = ('joined_exact', 'partial_no_residual', 'residual')
KEYS = ('after_cut', 'no_record', 'exact', 'other')
FIELDS = ('n', 'hit', 'late', 'unknown', 'wrong', 'repeat_previous',
          *DETAIL)


class Received:
    """The same sorted arrival stream and anonymous, size-free codes as GapStream."""
    def __init__(self, events):
        self.events = events
        self.arrival = [e['received_s'] for e in events]
        require(self.arrival == sorted(self.arrival), 'unsorted arrivals')

    def visible(self, start, end):
        # Both endpoints use exact nanoseconds. Arrival at the cut is excluded.
        # Only the small received fragment after a transition needs projection.
        left = bisect_left(self.arrival, float(Decimal(start) / NS))
        right = bisect_left(self.arrival, end / NS)
        out = []
        for i in range(left, right):
            e = self.events[i]
            occurrence = e['occurred_s']
            if Decimal(str(occurrence))*NS >= start:
                out.append((occurrence, _code(observe(e)[1], False)))
        # Retain delivery order on equal occurrence times as the observer does.
        return sorted(out, key=lambda a: a[0])


def describe(rows, lex):
    if not rows:
        return 'no_record', None
    groups = _groups(rows, .020)
    if all(tuple(j for _, j in group) in lex.exact for group in groups):
        return 'exact', None
    partitions = [lex.partition(group) for group in groups]
    if any(rest for rest, _, _ in partitions):
        return 'other', 'residual'
    if any(partial for _, _, partial in partitions):
        return 'other', 'partial_no_residual'
    return 'other', 'joined_exact'


def counters():
    return {name: Counter(dict.fromkeys(FIELDS, 0)) for name in KEYS}


def observe_interval(events, lex, start, cut, q, previous, call, timely, totals):
    kind, detail = ('after_cut', None) if start >= cut else describe(events.visible(start, cut), lex)
    c = totals[q][kind]
    c['n'] += 1
    c['repeat_previous'] += int(call == previous)
    result = 'unknown' if call == 6 else 'wrong' if call != q else 'hit' if timely else 'late'
    c[result] += 1
    if detail:
        c[detail] += 1
        c[detail+'_'+result] += 1
        c[detail+'_repeat_previous'] += int(call == previous)


def tally(record, events, log, first, stale, lex):
    ts, qs = reference(record)
    arrivals = schedule(log)
    stream = Received(events)
    # Validate that the floating-point replay grid and the nominal nanosecond
    # cut select the same prefixes before any boundary is used for scoring.
    require(all(bisect_left(stream.arrival, t) == bisect_left(stream.arrival, (START+STEP*i)/NS)
                for i,t in enumerate(worker.DENSE)), 'clock rounding')
    seen = []
    for i in range(0, len(log), 4):
        t = START + STEP*i
        j = bisect_left(ts, t)-1
        if j > 0 and t-ts[j] <= START:
            seen.append(j)
            stop = min(HORIZON, ts[j+1]) if j+1 < len(ts) else HORIZON
            call = log[i][1]
            timely = verdict(qs[j], arrivals[i], t, stop, call) == 'hit'
            observe_interval(stream, lex, ts[j], t, qs[j], qs[j-1], call, timely, first)
        if i+3 >= len(log):
            continue
        delivered = arrivals[i+3]
        require(delivered < HORIZON, 'censored late decision')
        k = bisect_right(ts, delivered)-1
        now, joint = log[i+3][1:3]
        if qs[j] == joint and qs[k] != joint:
            require(k == j+1, 'multiple transitions in this response')
            observe_interval(stream, lex, ts[k], t+3*STEP, qs[k], qs[j], now, True, stale)
    require(seen == [j for j in range(1,len(ts)) if ts[j] < HORIZON], 'missing first cut')


def totals(cells):
    out = counters()
    for by_kind in cells:
        for name, c in by_kind.items():
            require(c['n'] == c['hit']+c['wrong']+c['late']+c['unknown'], 'counts')
            require(c['repeat_previous'] <= c['wrong'], 'previous')
            if name == 'other':
                require(c['n'] == c['joined_exact']+c['partial_no_residual']+c['residual'], 'groups')
                for field in ('hit', 'late', 'unknown', 'wrong', 'repeat_previous'):
                    require(c[field] == sum(c[d+'_'+field] for d in DETAIL), 'detail accounting')
            out[name].update(c)
    return out


def check_counts(groups, scores, checks):
    buckets = {k:totals(v) for k,v in groups.items()}
    f = sum(buckets['first'].values(), Counter())
    baseline = scores['r06']['instant']
    require(f['n'] == 2594 == baseline['first'] and not buckets['first']['after_cut']['n']
            and f['hit'] == baseline['first_hit'] and f['wrong'] == baseline['first_wrong'],
            'first cut check')
    expected = checks['stale']
    s = buckets['stale']
    all_s = sum(s.values(), Counter())
    visible = s['exact']+s['other']
    require(all_s['n'] == expected['stale'] == scores['r06']['survival']['late'] and
            s['after_cut']['n'] == expected['at_or_after_observation_cut'] and
            s['no_record']['n'] == expected['no_new_event'] and
            visible['n'] == expected['event_seen'], 'stale population')
    for key, old in [('hit','now_right'), ('repeat_previous','same_wrong'), ('unknown','unknown')]:
        require(all_s[key] == expected.get(old, 0) and
                visible[key] == expected.get('event_seen_'+old, 0), 'stale outcome')
    for q in range(6):
        prior = sum(groups['first'][q].values(), Counter())
        require(prior['n'] == sum(p['instant'][q]['first'] for p in scores['profiles'].values())
                and prior['hit'] == sum(p['instant'][q]['first_hit'] for p in scores['profiles'].values())
                and prior['wrong'] == sum(p['instant'][q]['first_wrong'] for p in scores['profiles'].values())
                and sum(c['n'] for c in groups['stale'][q].values()) == expected.get('current_q'+str(q),0),
                'phase accounting')
    return buckets


def recount(archive, mode, lex):
    trace = read(mode+'94_trace')
    scores = read(mode+'94_result')
    checks = read(mode+'94_check')
    digest = worker.sha(HERE/(mode+'94_trace.json'))
    require(trace['mode'] == scores['mode'] == checks['mode'] == mode and
            trace['selection'] == scores['selection'] == worker.PIN and
            trace['methods'] == list(worker.METHODS) and len(trace['runs']) == 252 and
            digest == scores['trace'] == checks['trace'] and
            trace['protocol'] == worker.sha(Path(worker.measure93.__file__)) and
            trace['parent'] == worker.sha(Path(worker.measure93.measure90.__file__)) and
            trace['jitter'] == worker.sha(HERE/'jitter89.py'), 'changed inputs')
    groups = {name:[counters() for _ in range(6)] for name in ('first','stale')}
    # Worker streams start fresh RNGs at indices 0 and 36. Padding retains the
    # r06 index without opening any other archive or reading r05 validation runs.
    inputs = [archive[0]]*36 + archive
    for i, ((record, _, events), (uid, log)) in enumerate(zip(
            worker.streams(inputs,mode),trace['runs'],strict=True)):
        if i < 36:
            continue
        require(record['run_id'] == uid, 'misaligned run')
        tally(record, events, log, groups['first'], groups['stale'], lex)
    return dict(trace=digest, total=check_counts(groups, scores, checks), by_q0_to_q5=groups)


def compute(root):
    require(ARCHIVES['r06'][1] == DIGEST, 'r06 identity')
    archive = runs(root,'r06')
    base = worker.measure93.measure90
    words, _ = base.load(base.PIN)
    lex = Routine(words)
    require(lex.exact == worker.load(worker.PIN)[0].core.core.state.stream.lex.exact, 'dictionary')
    data = {}
    for mode in MODES:
        data[mode] = recount(archive, mode, lex)
        print(mode, [[v['n'] for v in group.values()] for group in data[mode]['total'].values()], flush=True)
    return dict(r06=DIGEST, selection=worker.PIN, dictionary_selection=base.PIN,
                dictionary_size=len(lex.exact), gap_seconds=.020,
                first='first 200ms anchor strictly after onset, immediate response by deadline and before phase end',
                stale='phase at receipt of stale survival, simultaneous recurrence compared to that phase',
                exact='all visible post-change groups exactly match complete r05 routine words',
                caution='Retrospective only. No individual task attribution or independent corporate labels.',
                modes=data)


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'arguments')
    output = compute(Path(root))
    if flags:
        with (HERE/'context95.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(output == read('context95'), 'changed result')
