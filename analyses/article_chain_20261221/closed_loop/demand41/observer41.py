"""Third observation point after delivery of the original answer."""
from config41 import AGE, PHASES
from workflow_phase_review.task_demand import estimate, agreement


def calculate(packet, tick):
    jobs,requests,prior,begin = (packet[k] for k in ('jobs','requests','prior','begin'))
    result = estimate(jobs,requests,begin,tick,AGE,exercise=True)
    return [dict(key=j['key'],demand=d,agreement=agreement(d,p))
            for j,d,p in zip(jobs,result,prior,strict=True)]


def consume(packet,key,begin,stamp):
    if begin < packet['tick'] <= packet['issued'] <= stamp < begin+AGE:
        matched = [r for r in packet['results'] if r['key']==key]
        if len(matched)==1:
            return {k:matched[0][k] for k in ('demand','agreement')}
    return {k:list(PHASES) for k in ('demand','agreement')}
