"""Aggregate timing and identifiability on two published incident charts.

Use only published timestamps, never the events' narrative, handles or code.
Do not infer q labels, case ownership, benign status or delivery latency.
"""
from pathlib import Path
import sys

from prepare135 import check, save
from workflow_phase_link_public.metr_incident import audit
from workflow_phase_link_public.metr_incident.timing import millis

DUE = 250
MARGINS = (0,12_000,60_000,300_000)


def bounds(a,b,spans,u):
    """Fixed UTC display bin [a,b), uncertainty on both chart endpoints."""
    check(type(a) is type(b) is type(u) is int and a<b and u>=0)
    possible = set()
    covering = set()
    for i,(left,right) in enumerate(spans):
        check(type(left) is type(right) is int and left<right)
        if left-u<b and right+u>a:
            possible.add(i)
        if left+u<=a and b<=right-u:
            covering.add(i)
    check(covering<=possible)
    return possible,covering


def can_assign_distinct(sets):
    """Check that even disallowing reuse cannot force a specific run.

    For each event, allow any of its full-bin candidates to be taken
    first. At step k only k previous rows have been used. Strictly more
    candidates than k guarantee a choice. A sufficient condition only.
    """
    if not sets or any(len(s)<2 for s in sets):
        return False
    return all(all(len(s)>j for j,s in enumerate(sorted(sets[:i]+sets[i+1:],key=len),1))
               for i in range(len(sets)))


def links(bins,spans,u):
    rows = [bounds(a,b,spans,u) for a,b in bins]
    cover = [full for hit,full in rows if hit]
    return dict(total=len(bins),empty=sum(not hit for hit,_ in rows),
                single=sum(len(hit)==1 for hit,_ in rows),
                multiple=sum(len(hit)>1 for hit,_ in rows),
                any_overlap=[len(hit) for hit,_ in rows],
                full_bin=[len(full) for _,full in rows],
                min_full_among_matched=min(map(len,cover),default=None),
                distinct_ambiguous_on_matched=can_assign_distinct(cover))


def opportunity(t,lo,hi,u):
    """Two independent stamp errors. No implied operational clock bound."""
    check(type(t) is type(lo) is type(hi) is type(u) is int and lo<hi and u>=0)
    possible = t+u>=lo-u and t-u<min(hi+u,lo+u+DUE)
    guaranteed = t-u>=lo+u and t+u<min(hi-u,lo-u+DUE)
    check(not guaranteed or possible)
    return possible,guaranteed


def onset(rows,u):
    possible = single_stable = inside = on = strict = 0
    positive = []
    for lo,hi,events in rows:
        flags = [opportunity(t,lo,hi,u) for t in events]
        possible += any(p for p,_ in flags)
        single_stable += any(g for _,g in flags)
        on += any(t==lo for t in events)
        inside += any(lo<=t<hi for t in events)
        strict += any(lo<t<min(lo+DUE,hi) for t in events)
        positive.extend(t-lo for t in events if lo<t<hi)
    return dict(marked=len(rows),nominal_inside=inside,nominal_equal=on,
                nominal_strict=strict,min_positive_ms=min(positive,default=None),
                possible_first_250ms=possible,one_stamp_certain_first_250ms=single_stable)


def run():
    data = audit.read_pinned(audit.METR_URL,audit.METR_SHA256)
    chart,_,epoch = audit.study_timeline(data)
    marks,_ = audit.victim_milestones(audit.read_pinned(audit.HF_URL,audit.HF_SHA256),epoch.year)
    bins = {key:[(millis((s-epoch).total_seconds()),millis((e-epoch).total_seconds()))
                 for s,e,kind,_ in marks if kind==key] for key in ('minute','day')}
    rows = [(millis(r['hfStart']),millis(r['hfEnd']),
             tuple(millis(r[k]) for k in ('read','write') if r[k] is not None))
            for r in chart['agents'] if r['hfStart'] is not None]
    spans = [(a,b) for a,b,_ in rows]
    check(len(bins['minute'])==19 and len(bins['day'])==2 and len(marks)==21)
    check(len(chart['agents'])==1206 and len(spans)==684)
    check(all(b-a==60000 for a,b in bins['minute']))
    return dict(metr=audit.METR_SHA256,victim=audit.HF_SHA256,
                one_incident=True,unmarked=len(chart['agents'])-len(rows),
                first_marks={str(u):onset(rows,u) for u in MARGINS},
                links={k:{str(u):links(v,spans,u) for u in MARGINS} for k,v in bins.items()},
                independent_task_intervals=None,phase_accuracy=None,corporate_validation=None)


if __name__=='__main__':
    save('alignment173',run(),sys.argv[1:])
