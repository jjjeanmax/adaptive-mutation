"""Paired review estimates and late platform outcomes. No live delivery times."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import sys

from observer import Review, predict, visible

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import audit38 as source

KINDS = {'APPROVED':'approval','COMMENTED':'comment','CHANGES_REQUESTED':'change'}
MODES = {'intact':(0,None),'60s':(60,None),'300s':(300,None),
         'lost_withdrawal':(0,'withdrawal'),'lost_approval':(0,'latest')}


def epoch(utc):
    if not utc.endswith('Z') or '.' in utc:
        raise ValueError('UTC seconds required')
    return int(datetime.fromisoformat(utc).timestamp())


def restore(reviews, dismissals):
    # A dismissal is never revealed at the time of the original review.
    old = Counter((stamp,rev) for state,stamp,rev,_,_ in reviews if state=='DISMISSED')
    keys = Counter((stamp,rev) for state,stamp,rev,_,_ in reviews
                   if state in ('APPROVED','DISMISSED'))
    if old!=Counter((stamp,rev) for _,_,stamp,rev,_ in dismissals) or any(
            keys[key]!=1 for key in old):
        raise ValueError('ambiguous dismissal')
    stream = []
    for state,stamp,rev,kind,own in reviews:
        event = 'approval' if state=='DISMISSED' else KINDS[state]
        stream.append(Review(epoch(stamp),event,rev,kind,own))
    for lost,state,stamp,rev,_ in dismissals:
        if state!='approved' or epoch(lost)<=epoch(stamp):
            raise ValueError('unverified historical approval')
        stream.append(Review(epoch(lost),'withdrawal',rev,target_time=epoch(stamp)))
    return stream


def entries(events, merged):
    def times(kind):
        return sorted(epoch(e[1]) for e in events if e[0]==kind)
    starts = times('added_to_merge_queue')
    stops = times('removed_from_merge_queue')
    repeated = len(starts)-len(set(starts))
    end = epoch(merged)
    ok = (len(starts)==len(stops) and times('merged')==[end]
          and all(a<b for a,b in zip(starts,stops))
          and all(a<b for a,b in zip(stops,starts[1:])))
    rows = []
    for i,cut in enumerate(starts):
        # The primary endpoint is purely temporal. Exit and merge can share a second.
        valid = ok and cut<end
        inside = valid and end<=stops[i]
        # +1s only as a sensitivity check on the last stay, never an observer input.
        adjacent = valid and i==len(starts)-1 and end==stops[i]+1
        status = ('unknown' if not valid else 'within' if inside else
                  'one_second_later' if adjacent else 'outside')
        rows.append((cut,status))
    return rows,repeated


def score(estimate, head, stay):
    if estimate.revision is None:
        return 'hold'
    if estimate.revision!=head:
        return 'wrong'
    return 'right_' + stay


def summarize(rows, setting, strict):
    delay,drop = MODES[setting]
    outcomes = Counter()
    reasons = Counter()
    provenance = Counter()
    later_withdrawal = []
    for stream,cut,head,stay in rows:
        rec = predict(visible(stream,cut,delay,drop),cut,check_conflicts=strict)
        reasons[rec.reason] += 1
        if rec.revision is not None:
            provenance[(rec.kind or 'unknown') + ('_other' if rec.own is False else
                       '_own' if rec.own else '_unknown')] += 1
            if rec.revision != head:
                # This fact is only observed after the prediction has been frozen.
                times = [r.time-cut for r in stream if r.state=='withdrawal'
                         and r.revision==rec.revision and r.target_time==cut-rec.age and r.time>cut]
                if times:
                    later_withdrawal.append(min(times))
        outcomes[score(rec,head,stay)] += 1
    right = len(rows)-outcomes['hold']-outcomes['wrong']
    return dict(n=len(rows),right=right,wrong=outcomes['wrong'],hold=outcomes['hold'],
                within=outcomes['right_within'],adjacent=outcomes['right_one_second_later'],
                unknown_stay=outcomes['right_unknown'],outside=outcomes['right_outside'],
                reasons=dict(sorted(reasons.items())),source=dict(sorted(provenance.items())),
                later_withdrawals=len(later_withdrawal),
                later_seconds=[min(later_withdrawal),max(later_withdrawal)] if later_withdrawal else [])


def report():
    events,timeline = source.load()
    source.audit(events,timeline)
    results = {}
    for group,ids in [('first',source.FIRST),('second',source.SECOND)]:
        initial,all_entries = [],[]
        missing = ties = 0
        for row,tl in zip(events,timeline,strict=True):
            if row['n'] not in ids:
                continue
            stream = restore(row['reviews'],tl['dismissals'])
            cuts,duplicates = entries(tl['events'],row['merged'])
            ties += duplicates
            missing += int(not cuts)
            for i,(cut,stay) in enumerate(cuts):
                case = (stream,cut,row['head'],stay)
                if i==0:
                    initial.append(case)
                all_entries.append(case)
        summary = dict(requests=len(ids),missing=missing,ties=ties)
        for part,rows in [('initial',initial),('all',all_entries)]:
            summary[part] = dict(stays=dict(sorted(Counter(r[3] for r in rows).items())))
            for mode in MODES:
                summary[part][mode] = {k:summarize(rows,mode,strict)
                                       for k,strict in [('latest',False),('checked',True)]}
        results[group] = summary
    return results


if __name__ == '__main__':
    print(json.dumps(report(),indent=2))
