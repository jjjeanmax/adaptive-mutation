"""Retrospective r08b phase changes. No replay, fitting or label amendment.

Each non-initial reference change strictly inside [0, observation_end) is one
trial. Recurrent phases count again. The end of an episode (q0) is retained
even when this actor will make no more calls. No call in a later episode can
supply an answer. The references come from score138 and are joined only to
the already sealed masks. A hit means exactly the singleton for the new q,
not proof that an alarm was raised or that the previous q was recognized.

The denominator for 'right' and 'right_250' is 'changes'. The conditional
denominator for 'first_*' and 'from_observation_250' is 'followup', i.e. a
strictly later registration by this actor in the same phase and episode.
'right' counts first hits before the next change, episode end or horizon.
'right_250' also requires <250 ms from the change. 'from_observation_250'
starts that budget at the first strictly later registration. A transition
with no hit contributes no latency sample and remains in the denominator.
Only 'inclusive_*' also credits an answer at the change itself. Such ties
have unknown order. Equal client returns can never certify positive slack.
The optional pair diagnostic 'both_sides_right' requires the last completed
registration strictly before the change (same episode, immediately prior
phase) and the first strictly later one to be correct. 'prior_available'
counts changes where both are observed. No imputation for an empty side.

Delays are differences between archived registrations and reference times,
reported as exact decimal ns of the recorded values, not clock resolution.
The separate checked SQLite table tests receipt of the SAME answers against
the local control, own finish and 250 ms on another clock (PLAN143C). Never
add these times to the archive or treat them as observed network delivery.
Local keys are rows/repeat/metric. The denominator is 'right' for both the
first hit and any hit before the next change, episode end or horizon.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
import sys

from score138 import clock, reference, UNIT, LIMIT
from scored143c import TRACE, trial, p, read, save, digest, check, HERE
import switch143 as original


WINDOW = LIMIT * UNIT


@dataclass(frozen=True)
class Change:
    start: int
    phase: int
    calls: tuple
    prior: int | None


def segments(run, refs, counts):
    end = clock(run['observation_end_s'])
    truth = [(clock(t['time_s']), t['state']) for t in run['truth']]
    episodes = [(clock(e['started_s']), clock(e['ended_s'])) for e in run['episodes']]
    check(truth[0] == (0, 0) and all(t<u and a!=b for (t,a),(u,b) in zip(truth,truth[1:])))
    check(all(a<b for a,b in episodes) and all(x[1]<y[0] for x,y in zip(episodes,episodes[1:])))
    by_phase = defaultdict(list)
    for k, (at,due,actor,q,_,_,_,j,_,returned) in enumerate(refs):
        if actor != 'agent':
            continue
        check(q == truth[j][1] and truth[j][0] <= at < end and at <= due <= returned)
        check(j+1 == len(truth) or at < truth[j+1][0])
        by_phase[j].append(k)
    for j,(start,q) in enumerate(truth):
        if not j:
            continue
        counts['recorded'] += 1
        if start >= end:
            counts['outside_horizon'] += 1
            continue
        counts['changes'] += 1
        # The closing q0 belongs to the episode ending at this stamp.
        matching = [(a,b) for a,b in episodes if a<=start<=b]
        check(len(matching)==1)
        a,b = matching[0]
        stop = min(end, truth[j+1][0] if j+1<len(truth) else end)
        check(start < stop)
        counts['short_window'] += int(stop-start < WINDOW)
        calls = tuple(k for k in by_phase[j] if refs[k][0]<=b and refs[k][-1]<=b)
        counts['other_episode_calls_ignored'] += len(by_phase[j])-len(calls)
        check(all(refs[k][0] < stop for k in calls))
        check(all(refs[k][0] <= refs[l][0] for k,l in zip(calls,calls[1:])))
        # Require a prior registration and return strictly before the change.
        # This is an extra two-sided diagnostic, never part of the estimator.
        prior = [k for k in by_phase[j-1] if a<=refs[k][0] and refs[k][-1]<start]
        yield Change(start, q, calls, prior[-1] if prior else None)


def summary(delays):
    """Report exact central pair and nearest-rank p95 among hits only."""
    ns = [format(Decimal(x) / UNIT, 'f') for x in sorted(delays)]
    n = len(ns)
    if not n:
        return dict(n=0)
    return dict(n=n, minimum=ns[0], middle=[ns[(n-1)//2], ns[n//2]],
                p95=ns[(95*n-1)//100], maximum=ns[-1])


def observations(change, refs, masks, stats, delays, local):
    start, q = change.start, change.phase
    right = 1<<q
    ties = [k for k in change.calls if refs[k][0]==start]
    later = [k for k in change.calls if refs[k][0]>start]
    hit = [k for k in later if masks[k]==right]
    tie_hit = any(masks[k]==right for k in ties)
    within = [k for k in hit if refs[k][0]-start<WINDOW]
    stats['changes'] += 1
    stats['tied_calls'] += len(ties)
    stats['tied_changes'] += int(bool(ties))
    stats['tied_right'] += int(tie_hit)
    stats['tied_exclusion'] += int(any(not masks[k]&right for k in ties))
    stats['tied_with_room'] += int(any(refs[k][0]<refs[k][1] for k in ties))
    if tie_hit or hit:
        delays['inclusive_from_change'].append(0 if tie_hit else refs[hit[0]][0]-start)
    stats['inclusive_right'] += int(tie_hit or bool(hit))
    stats['inclusive_right_250'] += int(tie_hit or bool(within))
    stats['followup'] += int(bool(later))
    stats['no_followup'] += int(not later)
    stats['right'] += int(bool(hit))
    stats['right_250'] += int(bool(within))
    stats['exact_250'] += int(bool(hit) and refs[hit[0]][0]-start==WINDOW)
    stats['any_exclusion'] += int(any(not masks[k]&right for k in later))
    # Positive room is necessary but does not establish timely receipt.
    stats['right_250_with_room'] += int(any(refs[k][0]<refs[k][1] for k in within))
    stats['right_with_room'] += int(any(refs[k][0]<refs[k][1] for k in hit))
    for field in ('observed_250','first_right','first_excluded','first_covered_ambiguous',
                  'prior_available','both_sides_right','from_observation_250',
                  'from_observation_exact_250','first_hit_has_room'):
        stats.setdefault(field,0)
    for key in local:
        stats.setdefault(key+'/first_hit',0)
        stats.setdefault(key+'/any_hit',0)
    if not later:
        return
    first = later[0]
    at = refs[first][0]
    # The sealed archive has no ties at this second origin. Never break
    # such a tie by answer quality or evaluation order in a different set.
    check(len(later)==1 or at<refs[later[1]][0])
    delays['wait'].append(at-start)
    stats['observed_250'] += int(at-start<WINDOW)
    stats['first_right'] += int(masks[first]==right)
    stats['first_excluded'] += int(not masks[first]&right)
    stats['first_covered_ambiguous'] += int(masks[first]!=right and bool(masks[first]&right))
    prev = change.prior
    stats['prior_available'] += int(prev is not None)
    stats['both_sides_right'] += int(prev is not None and masks[prev]==1<<refs[prev][3]
                                     and masks[first]==right)
    if not hit:
        return
    detected = refs[hit[0]][0]
    delays['from_change'].append(detected-start)
    delays['from_observation'].append(detected-at)
    stats['from_observation_250'] += int(detected-at<WINDOW)
    stats['from_observation_exact_250'] += int(detected-at==WINDOW)
    stats['first_hit_has_room'] += int(detected < refs[hit[0]][1])
    for key, timely in local.items():
        stats[key+'/first_hit'] += int(timely[hit[0]])
        stats[key+'/any_hit'] += int(any(timely[k] for k in hit))


def tapes(earlier, checked, i, mode, nrows):
    """One mask per registration. Different timing repeats are never pooled."""
    local = {}
    masks = None
    for size in trial.SIZES:
        group = f'{size}/{mode}/{i}'
        rows = p.unpack(earlier.pop(group)[1])
        current = [r[2] for r in rows]
        check(len(current)==nrows and all(type(m) is int and 0<m<64 for m in current))
        check(masks is None or masks==current)
        masks = current
        for rep in range(3 if size==1 and mode=='clean' else 1):
            same, answers, costs = checked.pop(f'{group}/{rep}')
            check(same==nrows)
            timely = []
            for (a,b),m,(control,ready,end,_,_) in zip(p.unpack(answers),masks,p.unpack(costs),strict=True):
                check(a==b==m and 0<ready<=end and control>0)
                timely.append(ready < min(control,end,LIMIT))
            local[f'{size}/{rep}'] = timely
    return masks, local


def audit(root):
    p.provenance(root)
    check(digest(HERE/'times143.json')==trial.TRACE and digest(HERE/'times143c.json')==TRACE)
    old, new = read('times143'), read('times143c')
    check(old['pins']==original.pins() and old['seed']==original.SEED)
    check(new['pins']==trial.pins() and new['seed']==trial.SEED)
    counts = Counter()
    groups = defaultdict(Counter)
    delays = defaultdict(lambda:defaultdict(list))
    for i,run in enumerate(p.m.source(root)):
        check(clock(run['observation_end_s'])==clock(24))
        counts['runs'] += 1
        refs = reference(run)
        counts['registrations'] += len(refs)
        changes = list(segments(run,refs,counts))
        for mode in trial.MODES:
            masks, local = tapes(old['batches'],new['batches'],i,mode,len(refs))
            for change in changes:
                for key in (mode+'/all', f'{mode}/q{change.phase}'):
                    observations(change,refs,masks,groups[key],delays[key],local)
    check(not old['batches'] and not new['batches'])
    check(counts['runs']==12 and counts['registrations']==6088)
    check(counts['changes']==counts['recorded']-counts['outside_horizon']==108)
    latency, sqlite = {}, {}
    for mode in trial.MODES:
        check(groups[mode+'/all']['changes']==counts['changes'])
        check(groups[mode+'/all']==sum((groups[f'{mode}/q{q}'] for q in range(6)),Counter()))
    for key,cell in groups.items():
        check(cell['changes']==cell['no_followup']+cell['followup'])
        check(cell['followup']==cell['first_right']+cell['first_covered_ambiguous']+cell['first_excluded'])
        check(cell['right_250']<=cell['from_observation_250']<=cell['right']<=cell['followup'])
        check(cell['right_250']+cell['exact_250']<=cell['right'])
        check(cell['from_observation_250']+cell['from_observation_exact_250']<=cell['right'])
        latency[key] = {k:summary(delays[key][k]) for k in
                        ('wait','from_change','from_observation','inclusive_from_change')}
        check(latency[key]['wait']['n']==cell['followup'] and latency[key]['from_change']['n']==cell['right'])
        check(latency[key]['inclusive_from_change']['n']==cell['inclusive_right'])
        sqlite[key] = {k:cell.pop(k) for k in list(cell) if '/' in k}
    return dict(trace143=trial.TRACE,trace143c=TRACE,horizon_s=24,budget_ns=LIMIT,counts=counts,
                archive=groups,archive_delay_ns=latency,checked_local_given_hit=sqlite)


if __name__=='__main__':
    save('handover144',audit(Path(sys.argv[1])),sys.argv[2:])
