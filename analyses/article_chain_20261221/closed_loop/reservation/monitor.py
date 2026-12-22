"""Causal laboratory observer. No role, scenario, clock deltas or client code as features."""
from uuid import UUID

import choice
from estimate import classify, MS, PHASES
from reservation.sink import check, binding


def view(order, first, receipt):
    raw = order['reply']['answer']
    def strip(r,ans):
        return dict(sent=r['sent'],arrived=r['arrived'],peer=r['peer'],ticket=r['ticket'],
                    reply=dict(r['reply'],answer=ans))
    copy = dict(receipt['reply']['answer'])
    if raw['distorted'] is not None:
        copy['box'] = raw['distorted']
    return [strip(order,dict(grant=raw['grant'])),strip(first,first['reply']['answer']),
            strip(receipt,copy)]


def check_inputs(who, records, tick):
    tickets = set()
    end = 0
    check(type(tick) is int and len(records)==3)
    for row,(peer,kind) in zip(records,(('source','next'),('service','prepare'),('recorder','reserve'))):
        data = row['reply']
        check(row['peer']==peer and data['kind']==kind and data['identity']==who
              and row['ticket']==data['ticket'] and data['ticket'] not in tickets
              and type(row['sent']) is type(row['arrived']) is int
              and end<=row['sent']<=row['arrived']<tick and tick-row['sent']<250*MS)
        end = row['arrived']
        tickets.add(data['ticket'])
    grant,record,receipt = [item['reply']['answer'] for item in records]
    check(set(grant)=={'grant'} and set(receipt)=={'count','box'}
          and set(record)=={'service','version','latency','history','refresh','target'}
          and type(record['version']) is int and record['version']==1
          and type(receipt['count']) is int and receipt['count']==0)
    wanted, target = grant['grant'],record['target']
    for b in (target,receipt['box'],wanted):
        if b is not None:
            binding(who,b)
            check(UUID(hex=b).version==4 and b not in who.values())
    check(target is not None and receipt['box'] is not None)
    if target!=receipt['box']:
        state='conflict'
    elif wanted is None:
        state='absent'
    else:
        state='match' if wanted==target else 'different'
    history = record['history']
    check(history in ([['use','e',200],['advertise','s',200]],
                      [['use','s',200],['advertise','e',200]]))
    facts='both' if history[0][1]=='e' else 'reverse'
    updates=record['refresh']
    check(updates in ([],[['s',200]],[['e',200]]))
    keep = {'s':'e','e':'s'}[updates[0][0]] if updates else None
    return state,keep,facts,record['service']


def estimate(who,records,tick):
    try:
        state,keep,facts,service = check_inputs(who,records,tick)
        code, = classify(who['operation'],service)
        check(code in PHASES[1:])
        phases = ['q0'] if state=='match' else [code] if state=='different' else ['q0',code]
        return dict(valid=True,phases=phases,mechanism=code,dependency=keep,reason=state,facts=facts)
    except (ValueError,KeyError,IndexError,TypeError,AttributeError):
        return dict(valid=False,phases=list(PHASES),mechanism=None,reason='invalid',
                    dependency=None,facts=None)


def action(policy,who,records,tick,answer,seed):
    if policy=='direct':
        try:
            state,keep,_,_ = check_inputs(who,records,tick)
            return {'e':'aE','s':'aS',None:'a0'}[keep] if state=='different' else 'a0'
        except (ValueError,KeyError,IndexError,TypeError,AttributeError):
            return 'a0'
    check(policy in ('static','linked','phase','reactive'))
    if policy=='static' or not answer['valid'] or 'q0' in answer['phases']:
        return 'a0'
    if policy=='phase':
        return choice.pick('PI_phase',answer['phases'],answer['facts'],seed)
    return {'e':'aE','s':'aS',None:'a0'}[answer['dependency']]
