"""Passive per-call receipt checks for a shared worker. No action authorization.

The closed exercise maps a destination mismatch to a task role. It cannot
establish an incident or autonomy. In normal use both roles remain possible.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_live_object import mechanism
from .task_receiver import decision_digest

ALL = list(PHASES)
FIELDS = ('session','boot','task','transaction','version','slot','generation')


def valid_key(key):
    return (type(key) is list and len(key)==len(FIELDS) and
            names(key[:4]+key[5:6]) and
            all(natural(key[k]) and key[k]>0 for k in (4,6)))


def _observe(pair, key, kind, begin, tick):
    if type(pair) is not list or len(pair)!=2:
        return None
    targets = set()
    for channel, r in enumerate(pair):
        if not (type(r) is dict and set(r)=={'key','target','channel','seen'}
                and valid_key(r['key']) and r['key']==key
                and names([r['target']]) and r['channel']==kind+str(channel)
                and natural(r['seen']) and begin <= r['seen'] < tick):
            return None
        targets.add(r['target'])
    return next(iter(targets)) if len(targets)==1 else None


def estimate(obs, begin, tick, limit, *, exercise=False):
    """The same exact operation can have either role. No reference or mode parameter."""
    result = dict(phases=ALL.copy(),operation_only=ALL.copy(),order_only=ALL.copy(),
                  reason='invalid_input',tick=tick,automatic_defender_action_authorized=False)
    try:
        require(all(natural(t) for t in (begin,tick,limit)) and begin < tick < begin+limit,'age')
        require(type(obs) is dict and set(obs)=={'key','work','seen','order','use'}
                and valid_key(obs['key']) and natural(obs['seen'])
                and begin <= obs['seen'] < tick,'request')
        key = obs['key']
        q = mechanism(key[3],obs['work'])
        require(q in ALL[1:],'mechanism')
        both = ['q0',q]
        result.update(phases=both,operation_only=both,reason='missing_or_conflicting_link')
        order = _observe(obs['order'],key,'order',begin,tick)
        use = _observe(obs['use'],key,'use',obs['seen'],tick)
        if order is not None and use is not None:
            result['reason'] = 'observed_match' if order==use else 'observed_mismatch'
            if exercise is True:
                result['phases'] = ['q0'] if order==use else [q]
        return result
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return result


def seal(key, answer, begin, issued, limit):
    require(valid_key(key) and all(natural(x) for x in (begin,issued,limit,answer['tick']))
            and limit>0 and begin < answer['tick'] <= issued,'invalid issue')
    return dict(key=list(key),answer=answer,begin=begin,issued=issued,limit=limit)


def current(packet, expected_digest, binding, received, now):
    """Must run under the same serialization boundary as the per-slot consumer."""
    def held(reason):
        return dict(phases=ALL.copy(),reason=reason,automatic_defender_action_authorized=False)

    try:
        if decision_digest(packet)!=expected_digest:
            return held('unbound')
        key = packet['key']
        if not valid_key(key) or not valid_key(binding) or binding!=key:
            return held('not_current')
        answer = packet['answer']
        start,issued,limit = (packet[k] for k in ('begin','issued','limit'))
        if not (all(natural(t) for t in (start,answer['tick'],issued,received,now,limit))
                and start < answer['tick'] <= issued <= received <= now < start+limit):
            return held('expired')
        phases = answer['phases']
        if not (answer['automatic_defender_action_authorized'] is False
                and names(phases) and set(phases)<=set(ALL)):
            return held('untrusted')
        return dict(phases=phases.copy(),reason='same_call',
                    automatic_defender_action_authorized=False)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError):
        return held('unbound')
