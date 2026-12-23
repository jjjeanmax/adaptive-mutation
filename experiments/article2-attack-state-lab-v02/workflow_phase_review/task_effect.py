"""Passive two-part observer. Assignment conformance is a laboratory proxy only."""
from hashlib import sha256
import json

from .task_pool import ALL, valid_key
from .task_live_object import mechanism
from .evaluate import names, natural, require


METHODS = ('route','operation','pointer','reread','bound')
VERSION = 'effects/1'
LIMIT = 250_000_000


def stamp(raw):
    return sha256(json.dumps(raw,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def quantity(work, part):
    return 1 + int(stamp([work['product'], part])[:4],16) % 97


def same(row, key, part, begin, tick):
    return (type(row) is dict and valid_key(row['key']) and row['key']==key
            and type(row['part']) is int and row['part']==part
            and natural(row['at']) and begin<=row['at']<tick)


def resolve(doc, event, work, start, tick, q, *, strict):
    """Pointer-only and reread controls intentionally omit transaction validation."""
    unknown = ['q0',q]
    try:
        if not (type(event) is dict and set(event)=={
                'key','part','at','path','receipt','payload','effects'}
                and valid_key(event['key']) and type(event['part']) is int
                and event['part']==doc['part'] and natural(event['at'])
                and start<=event['at']<tick and event['path']==doc['path']):
            return unknown
        if strict and not (same(event,doc['key'],doc['part'],start,tick)
                           and event['receipt']==doc['receipt']
                           and event['payload']==stamp(work)):
            return unknown
        changes=event['effects']
        if not (type(changes) is list and len(changes)==2 and
                all(type(r) is list and len(r)==2 and natural(r[1]) for r in changes)
                and sorted(row[0] for row in changes)==sorted(doc['accounts'])):
            return unknown
        amount=quantity(work,doc['part'])
        touched={a for a,n in changes if n>0}
        if not touched or (strict and any(n not in (0,amount) for _,n in changes)):
            return unknown
        return ['q0'] if touched=={doc['allowed']} else [q]
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return unknown


def estimate(data,tick,*,exercise=False):
    """No phase, neighbor, action, run order or future label is an input."""
    fallback={k:list(ALL) for k in METHODS}
    result=dict(version=VERSION,tick=tick,automatic_defender_action_authorized=False,
                reason='invalid',answers=fallback)
    try:
        require(type(data) is dict and set(data)=={
            'key','part','begin','seen','work','assignment','pointer','reread','arrived'},'schema')
        begin,seen,at,key,part=(data[k] for k in ('begin','seen','arrived','key','part'))
        require(valid_key(key) and type(part) is int and part in (1,2)
                and all(natural(v) for v in (begin,seen,at,tick))
                and begin<=seen<=at<tick<begin+LIMIT,'time')
        work=data['work']
        q=mechanism(key[3],work)
        require(q in ALL[1:] and (work['field']!='channel' or work['channel']==key[3]),'work')
        pair=['q0',q]
        result.update(answers={k:pair.copy() for k in METHODS},reason='insufficient')
        doc=data['assignment']
        require(same(doc,key,part,begin,tick)
                and set(doc)=={'key','part','at','path','receipt','accounts','allowed'}
                and doc['at']<=seen and names(doc['accounts']) and len(doc['accounts'])==2
                and names([doc['receipt'],doc['path'],*doc['accounts'],*key[:4]])
                and doc['allowed'] in doc['accounts'],'assignment')
        if exercise is not True:
            result['reason']='purpose_not_established'
            return result
        def use(source,strict):
            return resolve(doc,data[source],work,seen,at+1,q,strict=strict)
        pointer,reread=use('pointer',False),use('reread',False)
        bound=use('reread',True)
        first=use('pointer',True)
        if len(first)==1 and first!=bound:
            bound=pair
        result.update(answers=dict(route=['q0'],operation=pair,pointer=pointer,reread=reread,bound=bound),
                      reason='effect' if len(bound)==1 else 'unresolved')
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        pass
    return result
