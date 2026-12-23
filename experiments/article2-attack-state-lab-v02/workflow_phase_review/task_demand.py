"""Passive matching for a recipient's pending input. Never infer an incident from a routing error."""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_live_object import mechanism


def estimate(jobs, requests, begin, tick, limit, *, exercise=False):
    """Only live service observations and the independent recipient view.

    Even a complete binding describes a consumer, not supplier intent. Restrict
    the singleton interpretation to explicitly closed exercises.
    """
    unknown = [list(PHASES) for _ in range(2)]
    try:
        require(all(natural(t) for t in (begin,tick,limit)) and begin < tick < begin+limit,'age')
        require(type(jobs) is list and type(requests) is list and len(jobs)==len(requests)==2,'pair')
        base, selected, identifiers = [], [], []
        for job in jobs:
            key = job['key']
            require(type(key) is list and len(key)==5 and names(key) and
                    set(job)=={'key','tickets','selected','work','started','seen'},'job')
            require(key[:2]+key[4:]==jobs[0]['key'][:2]+jobs[0]['key'][4:],'version')
            require(names(job['tickets']) and len(job['tickets'])==2 and
                    job['selected'] in job['tickets'],'operation pair')
            require(natural(job['started']) and natural(job['seen']) and
                    begin < job['started'] <= job['seen'] < tick,'service order')
            identifiers.extend(key[2:4]+job['tickets'])
            q = mechanism(key[3],job['work'])
            require(q in PHASES[1:],'work')
            base.append(['q0',q])
        require(names(identifiers+jobs[0]['key'][:2]+jobs[0]['key'][4:]),'ambiguous task')
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return unknown
    if exercise is not True:
        return base
    try:
        for i,(job,r) in enumerate(zip(jobs,requests)):
            if r is None:
                selected.append(base[i])
                continue
            require(set(r)=={'key','reservation','selected','slots','tickets','opened','read','seen'}
                    and r['key']==job['key'],'unbound demand')
            require(names(r['slots']) and len(r['slots'])==2 and r['selected'] in r['slots']
                    and names(r['tickets']) and len(r['tickets'])==2
                    and set(r['tickets'])==set(job['tickets']),'incomplete mapping')
            require(all(natural(r[t]) for t in ('opened','read','seen')) and
                    begin < r['opened'] < job['started'] <= job['seen'] < r['read'] <= r['seen'] < tick,
                    'unavailable demand')
            identifiers.extend([r['reservation'],*r['slots']])
            match = r['tickets'][r['slots'].index(r['selected'])]==job['selected']
            selected.append([base[i][0 if match else 1]])
        require(names(identifiers+jobs[0]['key'][:2]+jobs[0]['key'][4:]),'repeated reservation')
        return selected
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        return base


def agreement(demand, previous):
    """Only keep a singleton when both sources returned it independently."""
    if len(demand)==1 and demand==previous:
        return demand
    return [q for q in PHASES if q in demand or q in previous] or list(PHASES)
