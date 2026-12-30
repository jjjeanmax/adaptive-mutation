"""Report contradictory input maps for a closed two-job experiment.

The request is observed before use. Maps describe destination slots, not the
supplier's intended purpose. The caller authenticates the earlier answers and
the receiver's session; there is no control action. No singleton for a live
incident can be inferred from these roles.
"""
from .evaluate import natural, require
from .task_bound_writes import view, receipt, SOURCES
from .task_demand import estimate

RULES=('D','C','H','T')


def assess(jobs, requests, begin, tick, limit, frame, answers, seen, *,
           exercise=False):
    """C widens on an attested contradiction. H and T are diagnostic guesses."""
    original=estimate(jobs,requests,begin,tick,limit,exercise=exercise)
    result={r:[list(x) for x in original] for r in RULES}
    if exercise is not True:
        return result
    try:
        require(all(natural(t) for t in (begin,seen,tick,limit)) and
                begin < seen < tick < begin+limit,'age')
        require(len(answers)==len(jobs)==len(requests)==2,'pair')
        base=estimate(jobs,requests,begin,tick,limit)
        for i,(job,req,past) in enumerate(zip(jobs,requests,answers,strict=True)):
            if len(original[i])!=1 or len(base[i])!=2:
                continue
            row,starts=view(job['key'],frame,begin,seen)
            require(row['service']==job and past['key']==job['key']==req['key'],'job')
            require(seen < req['read'],'late evidence')
            require(past['answers']['open']==base[i],'wrong pair')
            require(set(req['slots'])==set(row['order']['cells']),'slots')
            maps=[receipt(frame[source],starts,seen) for source in SOURCES]
            selected=job['selected']
            slot=maps[0][selected]
            if any(m[selected]!=slot for m in maps):
                continue
            by_supplier=[base[i][int(row['order']['assigned']!=slot)]]
            if any(past['answers'][s]!=by_supplier for s in SOURCES):
                continue
            if req['slots'][req['tickets'].index(selected)]==slot:
                continue
            hypothesis=[base[i][int(req['selected']!=slot)]]
            result['T'][i]=hypothesis
            if past['answers']['direct']==by_supplier:
                result['C'][i]=base[i]
                result['H'][i]=hypothesis
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return {r:[list(x) for x in original] for r in RULES}
    return result
