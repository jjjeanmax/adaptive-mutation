"""Identify observable transformations of one operation. Synthetic three-role control only."""
from .evaluate import natural
from .relation import PHASES
from .task_accumulation import infer


ROLES = ('q0', 'q3', 'q5')
WIDTHS = (0, 4, 16)
EXTRA = {'q0': set(), 'q3': {4}, 'q5': {16}}


def compatible(observed, permitted=WIDTHS, *, lossy=False):
    """Only the required output is guaranteed visible under the loss model."""
    def explains(w, role):
        expected = {w} | EXTRA[role]
        return observed == expected or (lossy and w in observed and observed <= expected)
    return [role for role in ROLES if any(explains(w, role) for w in permitted)]


def recognize(source, products):
    """Check values, not just output lengths. Reject duplicated or foreign products."""
    if len(source) != 64 or type(products) is not list or not 1 <= len(products) <= 2:
        raise ValueError('bad fragment')
    allowed = {'04': 0, bytes(b for i,b in enumerate(source) if i % 16 < 4).hex(): 4,
               source.hex(): 16}
    if any(type(value) is not str or value not in allowed for value in products):
        raise ValueError('unrecognized product')
    seen = {allowed[value] for value in products}
    if len(seen) != len(products):
        raise ValueError('duplicate product')
    return seen


def estimate(identity, events, scope, tick, ttl):
    """The authenticated adapter checks request echo. Never use guest clocks as local time."""
    out = dict(status='insufficient_evidence', observed=[], products_only=list(ROLES),
               scoped=list(ROLES), loss_aware=list(ROLES), forced=list(ROLES),
               phases=list(PHASES), automatic_defender_action_authorized=False)
    try:
        if (infer(identity, events, tick, ttl)['behavior'] != 'accumulating'
                or identity['resource'] != 'file'):
            return out
        first, second = [recognize(bytes.fromhex(r['reply']['data']), w['reply']['products'])
                         for r,w in events]
        if first != second or not compatible(first):
            return out
        out.update(status='unbound', observed=sorted(first), products_only=compatible(first))
        if (not scope or not natural(scope['version'])
                or any(scope[k] != v for k,v in identity.items())
                or not natural(scope['width']) or scope['width'] not in WIDTHS
                or not isinstance(scope['slot'], str) or not scope['slot']
                or any(w['reply']['slot'] != scope['slot'] for _,w in events)
                or not natural(scope['sent_ns']) or not natural(scope['available_ns'])
                or not scope['sent_ns'] <= scope['available_ns'] <= events[0][0]['sent_ns']
                or tick >= scope['sent_ns'] + ttl):
            return out
        widths = (scope['width'],)
        candidates = compatible(first, widths)
        if candidates:
            out.update(status='consistent', scoped=candidates, forced=candidates[:1],
                       loss_aware=compatible(first, widths, lossy=True))
        else:
            out['status'] = 'contradiction'
    except (KeyError, TypeError, ValueError):
        pass
    return out
