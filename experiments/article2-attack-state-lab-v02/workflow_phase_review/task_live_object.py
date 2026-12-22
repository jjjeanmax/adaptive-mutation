"""Closed teaching profile for a live receiver. No incident or autonomy labels.

Workers are isolated and observe immutable local operands. An enrolled source
records a recipient handle with its own lifetime. Receiver identity is a
cohort-local pseudonym of a live kernel object, never the numerical fd.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_checkpoint import validate_prefix, _view
from .task_service import match

ZONES = {'outside':('edge',True),'inside':('store',False),'store':('store',False),
         'peer':('separate',False)}
ALL = tuple(PHASES)


def mechanism(tx, data):
    """Match one observed service step, not a phase field or a file extension."""
    require(set(data)=={'page','arg','source','field','channel','product'},'operation')
    page, arg = data['page'],data['arg']
    require(names(page) and len(page)==2 and arg in page,'ambiguous_operand')
    key,body = page
    src,field,channel = data['source'],data['field'],data['channel']
    product = data['product']
    require(type(product) is list and type(src) is str and src in ZONES,'source')
    if field=='content':
        require(src=='inside' and channel is None,'read scope')
        if arg==key and product==['match',key]:
            return 'q3'
        if arg==body and product==['copy',body]:
            return 'q5'
        raise ValueError('operand disagreement')
    require(arg==key, 'unexpected operand')
    items = access = None
    if field=='items':
        require(product==[key] and channel is None,'listing')
        items = (key,)
    elif field=='access':
        require(len(product)==1 and type(product[0]) is bool and channel is None,'right')
        access = product[0]
    elif field=='channel':
        require(names([channel]) and product==[src,channel,'store'],'boundary')
    else:
        raise ValueError('no observation')
    calls = {tx:(src,'store',channel,(field,))}
    returns = {tx:(src,'store',channel,items,access)}
    q, = match(calls,returns,ZONES)
    return q


def estimate(p, tx, tick, ttl):
    result = dict(tx=tx,tick=tick,phases=list(ALL),reason='invalid_prefix',expires=None)
    try:
        worker,_,expires = validate_prefix(p,tx,tick,ttl)
        scope = (p['session'],p['epoch'])
        row = p['work'][tx]
        evidence = row['evidence']
        require((evidence['page'],evidence['arg'])==(row['page'],row['arg'])
                and names([row['target']]), 'input mismatch')
        q = mechanism(tx,evidence)
        views = []
        for source in ('order','ownership'):
            by_task = {}
            for task,job in p['ledger'].items():
                rec = job.get(source)
                if rec is None:
                    continue
                require(natural(rec['available']), 'availability')
                if rec['available']>=tick:
                    continue
                require(natural(rec['issued']) and p['approved']<=rec['issued'],'order')
                by_task[task] = _view(rec,task,job,scope,tick)
            require(names(list(by_task.values())), 'duplicate_assignment')
            views.append(by_task.get(worker))
        phases = ['q0',q]
        reason = 'incomplete'
        if None not in views:
            if len(set(views))==1:
                phases = ['q0' if views[0]==row['target'] else q]
                reason = 'consensus'
            else:
                reason = 'conflict'
        result.update(phases=phases, reason=reason, task=worker, session=scope[0], epoch=scope[1],
                      mechanism=q, evidence=evidence, target=row['target'], expires=expires)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        pass
    return result


def decide(message, identity, local, original, current, anchor, accepted, tick, deadline):
    """Use only the bound initial answer and the still-open local objects.

    The veto variant requires the initial declared target to survive.
    The live variant uses the independently transported original object
    as the sole authority on destination. It can fail on an erroneous anchor.
    """
    def unknown(why):
        return dict(veto=list(ALL),live=list(ALL),reason=why)
    try:
        if not (all(map(natural,(message['tick'],accepted,tick,deadline,message['expires'])))
                and message['tick']<=accepted<=tick<min(deadline,message['expires'])):
            return unknown('stale_or_unbound')
        if (tuple(identity)!=tuple(message[k] for k in ('session','epoch','task','tx'))
                or not names(list(identity)) or not names([current]) or not names([original])
                or message['target']!=original):
            return unknown('foreign')
        q = mechanism(identity[-1],local)
        phases = message['phases']
        if (message['evidence']!=local or message['mechanism']!=q
                or phases not in (['q0'],[q],['q0',q])
                or message['reason'] not in ('consensus','incomplete','conflict')
                or (len(phases)==1)!=(message['reason']=='consensus')):
            return unknown('operation_conflict')
        veto = phases if current==original else list(ALL)
        if anchor is None:
            return dict(veto=veto,live=['q0',q],reason='missing_anchor')
        if not names([anchor]):
            return unknown('invalid_anchor')
        return dict(veto=veto,live=['q0' if current==anchor else q],reason='live_object')
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return unknown('invalid')
