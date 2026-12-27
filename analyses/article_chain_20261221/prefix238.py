"""Audit r08b replay causality. No current client return, actor or task label at issue."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys

import live236c as h
from live237 import DirectHistory, predict
from live233 import HERE, a, check, f, verify_or_write, DispatchModel, MODES, support
from phase_request_worker_history import Call, Result, Seen
from phase_request_handler_history import handler
from phase_request_opening_scope import Change

DEST = HERE/'prefix238.json'
ARMS = ('trusted_previous_key', 'no_marker')


def ns(t):
    return round(t * 1_000_000_000)


def stamp(e):
    return ns(e['received_s'])


def direct(e):
    return e['source'] == 'http' and e['target'] != 'peer' and e['received_s'] < 24


def clocks(rec):
    """For audit only. The client receipt of this call is never a routing marker."""
    returned = {}
    for c in rec['clients']:
        token = c['actual_response_binding']['request_id']
        check(token not in returned)
        returned[token] = ns(c['time_s'])
    aux = {support.identity(e):stamp(e) for e in rec['events'] if e['source'] in ('auth','flow')}
    check(len(aux) == sum(e['source'] in ('auth','flow') for e in rec['events']))
    live, prev, out = {}, -1, Counter()
    for at, items in groupby(filter(direct, rec['events']), stamp):
        group = tuple(items)
        check(at > prev)
        out['groups'] += 1
        for e in group:
            start = ns(e['occurred_s'])
            end = returned[e['request_id']]
            key = e['server_session_before_id']
            check(prev < start <= at)
            out.update(n=1, same_service_stamp=int(start == at),
                       client_equal=int(end == at), client_later=int(end > at),
                       client_earlier=int(end < at), issued_prior=int(key in live),
                       confirmed_prior=int(key in live and live[key] < at))
            if support.identity(e) in aux:
                t = aux[support.identity(e)]
                out.update(aux_equal=int(t == at), aux_earlier=int(t < at), aux_later=int(t > at))
        for e in group:
            old, new = e['server_session_before_id'], e['server_session_after_id']
            receipt = returned.pop(e['request_id'])
            prior = live.pop(old, None)
            check(new not in live)
            live[new] = prior if prior is not None and old == new else receipt
        prev = at
    check(set(returned) == {e["request_id"] for e in rec["events"] if e["source"] == "http"
                            and e["target"] != "peer" and e["received_s"] >= 24})
    out["outside"] = len(returned)
    return out


class Observer:
    """Two separate policies. The first assumes a reliable, previously confirmed alias."""
    def __init__(self, model):
        self.arms = [(DirectHistory(model), h.Retained()) for _ in ARMS]
        self.pending = False

    def issue(self, at, calls, receipts, notice, visible):
        check(not self.pending)
        self.pending = True
        check(all(r.stamp < at for r in receipts))
        if visible is not None:
            check(visible.received < at)
        if notice is not None:
            check(notice[1] < at)
        replies = []
        for policy, (tracker, kept) in zip(ARMS, self.arms, strict=True):
            def earlier_lane(q):
                entry = tracker.live.get(q.before)
                if policy == 'no_marker' or entry is None:
                    return -1
                lane, token, opened, seen = entry
                if seen or any(x.token == token and x.after == q.before and
                               opened <= x.stamp < at for x in receipts):
                    return lane
                return -1
            lanes = tuple(earlier_lane(q) for q in calls)
            masks = predict(tracker, kept, at, calls, receipts, lanes, notice, visible)
            check(len(masks) == len(calls))
            replies.append((masks, lanes))
        return tuple(replies)

    def close(self, at, calls, results, names, bits):
        check(self.pending)
        for tracker, kept in self.arms:
            h.commit(kept, tracker, at, (calls, results), names, bits)
        self.pending = False


def full(rec, i, mode, model):
    """Reference with whole-file feature preprocessing, still no owner schedule."""
    record, aliases, names, bits = h.adapter(rec)
    notice = h.s.h.alerts(rec, 0)
    observer, rows = Observer(model), []
    for at, calls, receipts, results, _ in h.z.inputs(rec, i, mode, set()):
        note = None
        if notice and notice[1] < at:
            note, notice = notice, None
        answer = observer.issue(at, calls, receipts, note, h.visible(record, aliases, at))
        rows.append((at, answer))
        observer.close(at, calls, results, names, bits)
    return rows

def prefix(rec, i, mode, model, *, discard=None, stop_before_close=None):
    """Expose frames one at a time. Never pass the observer a reader or a record.

    Timing projections are for an offline harness. Stage A carries only current
    request fields, earlier receipts, and already available service notices.
    Stage B uses the new service results strictly after all forecasts for the
    timestamp. Retain earlier secondary evidence for later dependent receipts.
    """
    observer = Observer(model)
    client_times = [ns(c['time_s']) for c in rec['clients']]

    event_times = [stamp(e) for e in rec['events']]
    check(client_times == sorted(client_times) and event_times == sorted(event_times))
    check(len(rec['mutations']) <= 1)
    hidden = iter(f.m.losses(sys.maxsize, mode.removeprefix('both_'), i))
    services, rows = {}, []
    secondary, dependencies = defaultdict(list), defaultdict(list)
    notice_pending = True
    client_index = event_index = 0
    for at in sorted({stamp(e) for e in rec['events'] if direct(e)}):
        stop = bisect_right(event_times, at)
        current = [e for e in rec['events'][bisect_left(event_times, at):stop] if direct(e)]
        calls = []
        lost = []
        for e in current:
            lost.append(next(hidden))
            code = 0 if lost[-1] else handler(e['method'],e['path'])
            service = services.setdefault(e['target'],len(services))
            calls.append(Call(e['request_id'],e['server_session_before_id'],e['method'],service,code))
        calls = tuple(calls)
        until = bisect_left(client_times, at)
        receipts = []
        for c in rec['clients'][client_index:until]:
            earlier = c['actual_response_binding']
            receipts.append(Seen(earlier['request_id'], earlier['server_session_id'], ns(c['time_s'])))
        client_index = until
        notice = visible = None
        for change in rec['mutations']:
            seen = stamp(change)
            if seen < at:
                ended = ns(change['completed_s'])
                check(0 <= ended <= seen)
                if notice_pending:
                    notice, notice_pending = (ended,seen), False
                if change['from'] in services:
                    visible = Change(services[change['from']], ended, seen)
        answer = observer.issue(at, calls, tuple(receipts), notice, visible)
        rows.append((at, answer))

        if at == stop_before_close:
            return rows

        # Stage B. No current status, later alias, or contemporaneous secondary
        # evidence went into stage A, even when received at an equal timestamp.
        window = rec['events'][event_index:stop]
        event_index = stop
        bits, linked = {}, set()
        if discard is not None:
            evidence = window
            discard['linked'] += sum(bool(value) for _,src,value in support.support(window)
                                     if src == 'flow')
        else:
            for e in window:
                if e['source'] in ('auth','flow'):
                    secondary[support.identity(e)].append(e)
                if e['source'] == 'http' and e['target'] == 'peer':
                    dependencies[e['request_id']].append(e)
            evidence = list(current)
            downstream = set()
            for e in current:
                for item in secondary.get(support.identity(e), ()):
                    evidence.append(item)
                    if item['source'] == 'flow':
                        downstream.add(item['downstream_request_id'])
            for identifier in downstream:
                evidence.extend(dependencies.get(identifier, ()))
        for identity, source, value in support.support(evidence):
            if source == 'auth':
                bits[identity] = value
            if source == 'flow' and value:
                linked.add(identity)
        results = tuple(Result(e['request_id'], e['server_session_after_id'],
                               None if missing else e['status'], support.identity(e) in linked)
                        for e,missing in zip(current,lost,strict=True))
        observer.close(at, calls, results, tuple(services), bits)
    return rows


def truncated(rec, at):
    """Stop *before* this group's return. Omit even contemporaneous secondary rows."""
    keep = ('source', 'target', 'received_s', 'method', 'path', 'request_id',
            'server_session_before_id')
    events = [e for e in rec['events'] if stamp(e) < at]
    events.extend({k:e[k] for k in keep} for e in rec['events'] if stamp(e) == at and direct(e))
    return dict(events=events, clients=[c for c in rec['clients'] if ns(c['time_s']) < at],
                mutations=[e for e in rec['mutations'] if stamp(e) < at])


def flatten(groups, arm):
    return [pair for _, snapshots in groups for pair in snapshots[arm][0]]


def summarize(refs, pairs, first, frozen, masks):
    counters = [Counter() for q in range(6)]
    for j,(r, comparable, pair) in enumerate(zip(refs, frozen, masks, strict=True)):
        q = r[3]
        bit = 1 << q
        mask = pair[0]
        counters[q].update(n=1, correct=int(mask == bit), excluded=int(not mask & bit),
                           unknown=int(mask == 63), changed_main=int(mask != comparable[0]),
                           changed_fixed=int(pair[1] != comparable[1]),
                           first=int(j in first and mask == bit))
    all_good = all(x['n'] for x in counters)
    passed = [q for q,x in enumerate(counters) if x['n'] and
              5*x['correct'] >= 4*x['n'] and 20*x['excluded'] <= x['n']]
    pair_hits = sum(masks[l][0] == 1 and masks[r][0] == (1 << q) for q,l,r,_ in pairs)
    return dict(phases=counters, passed=passed, complete=all_good, pair=pair_hits)


def audit(root):
    schedule = h.f.m.source
    runs, masks, counts = {}, {}, Counter()
    sensitivity = defaultdict(Counter)
    cut_checks = Counter()
    for i, rec in enumerate(schedule(root)):
        clock_counts = clocks(rec)
        counts.update(clock_counts)
        for mode in MODES:
            # Distinct model instances avoid sharing the predictive cache.
            predictions = prefix(rec, i, mode, DispatchModel(json.loads(f.MODEL.read_bytes())))
            reference = full(rec, i, mode, DispatchModel(json.loads(f.MODEL.read_bytes())))
            check(predictions == reference)
            # Physically remove later records and the current results at three
            # fixed interior group ranks of each run, on both modes.
            for j in (len(predictions)//4, len(predictions)//2, 3*len(predictions)//4):
                stop = predictions[j][0]
                early = prefix(truncated(rec,stop), i, mode,
                               DispatchModel(json.loads(f.MODEL.read_bytes())), stop_before_close=stop)
                check(early == predictions[:j+1])
                cut_checks.update(cuts=1, groups=j+1)

            dropped = Counter()
            recent = prefix(rec, i, mode, DispatchModel(json.loads(f.MODEL.read_bytes())),
                            discard=dropped)
            all_links = sum(bool(v) for _,kind,v in support.support(rec['events']) if kind=='flow')
            sensitivity[mode]['links_lost'] += all_links - dropped['linked']
            for k, arm in enumerate(ARMS):
                available = sum(lane >= 0 for t, frame in predictions for lane in frame[k][1])
                check(available == (clock_counts['confirmed_prior'] if k == 0 else 0))
                column = flatten(predictions,k)
                masks[i,mode,k] = column
                sensitivity[mode][arm] += sum(x != y for x,y in
                                              zip(column,flatten(recent,k),strict=True))
    check(counts['n'] == 6088 and counts['groups'] == 5120)
    # Reveal archive labels and frozen predictions only for scoring.
    base, sealed = h.s.load(), h.u.load()
    summary = {}
    for i, rec in enumerate(schedule(root)):
        refs = h.s.t.prior.reference(rec)
        pairs, first = h.s.t.prior.groups(refs)
        counts.update(first=len(first), pairs=len(pairs))
        for mode in MODES:
            _, frozen = h.targets(f'{i}/{mode}', base, sealed)
            for k, arm in enumerate(ARMS):
                key = mode+'/'+arm
                row = summarize(refs, pairs, first, frozen, masks.pop((i,mode,k)))
                runs.setdefault(key, []).append(row)
    check(not masks and counts['first']==93 and counts['pairs']==524)
    for key, group in runs.items():
        phases = [Counter() for q in range(6)]
        for row in group:
            for dest, cell in zip(phases, row['phases'], strict=True):
                dest.update(cell)
        full_runs = [row for row in group if row['complete']]
        check(len(group)==12 and len(full_runs)==4)
        # Counter addition discards zero-valued fields. Keep them here.
        totals = Counter()
        for cell in phases:
            totals.update(cell)
        check(totals['n'] == counts['n'])
        if key.endswith('/trusted_previous_key'):
            check(not totals['changed_main'] and not totals['changed_fixed'])
        summary[key] = dict(phases=phases, totals=totals,
                            pair=sum(r['pair'] for r in group),
                            full_pass=sum(len(r['passed']) == 6 for r in full_runs))
    paths = [Path(__file__), f.MODEL, HERE/'live236c.py', HERE/'live233.py',
             HERE/'recover141.py', a.LAB/'phase_request_direct.py',
             a.LAB/'phase_request_opening_scope.py', a.LAB/'phase_request_opening_line.py',
             a.LAB/'phase_request_early_history.py', a.LAB/'phase_request_worker_history.py']
    return dict(pins={p.name:a.c.digest(p) for p in paths},
                forecasts236b=h.u.LOCK, forecasts234=h.s.LOCK,
                clocks=counts, prefix_equal_groups=counts['groups']*len(MODES),
                equal_mask_pairs=counts['n']*len(MODES)*len(ARMS),
                truncated=cut_checks, window_only=sensitivity,
                summary=summary, runs=runs, independent_owner=None,
                original_timeliness=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
