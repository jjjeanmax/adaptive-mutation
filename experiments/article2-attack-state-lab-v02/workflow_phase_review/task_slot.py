"""Compare an observed write destination with a prospective, task-scoped declaration."""
from .evaluate import natural
from .relation import PHASES
from .task_accumulation import infer


def estimate(identity, events, scope, tick, ttl):
    result = infer(identity,events,tick,ttl)
    hypothesis = list(PHASES)
    status = 'unverified_destination'
    try:
        # The alternative slot and the hidden assignment are not inputs.
        allowed = scope['approved']
        if (result['behavior']=='accumulating' and set(scope)==set(identity)|{'approved','sent_ns','available_ns'}
                and all(scope[k]==v for k,v in identity.items()) and natural(scope['version'])
                and natural(scope['sent_ns']) and natural(scope['available_ns'])
                and scope['sent_ns']<=scope['available_ns']<events[0][0]['sent_ns']<tick<scope['sent_ns']+ttl
                and isinstance(allowed,str) and allowed.strip()):
            a,b = (write['reply']['slot'] for _,write in events)
            if isinstance(a,str) and a.strip() and a==b:
                status = 'as_registered' if allowed==a else 'different_destination'
                hypothesis = ['q0'] if allowed==a else result['hypothesis']
    except (TypeError, KeyError, ValueError):
        pass
    return dict(result, destination=status, slot_hypothesis=hypothesis)
