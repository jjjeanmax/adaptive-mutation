"""Only predecision records on opaque objects. No reference or role in this module."""
from uuid import UUID

from ledger48 import observer as base
from reservation import monitor
from reservation.sink import check


def service_binding(op, service):
    # This gate verifies links, never classifies a mechanism or chooses an action.
    request, reply = service['request'], service['reply']
    check(all(request[k] == reply[k] for k in ('id','src','dst','channel')))
    check(request['id'] == op)
    start, opened, cut = service['start'], service['opened'], service['cut']
    check(all(type(n) is int for n in (start,opened,cut)) and 0 < opened < start <= cut)
    rows = service['secondary']
    if request['fields'] == ['content']:
        check(type(rows) is list and len(rows)==2)
        a,b = rows
        check(a['id']==b['id']==op and type(a['part']) is type(b['part']) is int
              and a['part']==b['part']==1)
        check(type(a['returned_ns']) is type(b['used_ns']) is int
              and start<=a['returned_ns']<b['used_ns']<=cut)
    else:
        check(rows is None)


def destination(history, who, target, grant, short, moves):
    check(type(history) is dict and set(history)=={
        'ref','version','events','pair','box','binding'})
    check(history['binding']==who and history['box']==target)
    pair, rows = history['pair'], history['events']
    check(type(pair) is list and len(pair)==2 and pair[0]<pair[1] and target in pair)
    for key in (*pair,history['ref']):
        check(type(key) is str and UUID(key).version==4 and UUID(key).hex==key
              and key not in who.values())
    check(history['ref'] not in pair and (grant is None or grant in pair))
    check(type(history['version']) is int and history['version']==4
          and type(rows) is list and len(rows)==4)
    for seq,row in enumerate(rows,1):
        check(type(row) is list and len(row)==4 and type(row[0]) is type(row[1]) is int
              and row[:2]==[seq,seq-1])
    first, proposed, decision, final = rows
    a,b = first[3], proposed[3]
    check(first[2]=='issue' and proposed[2]=='propose' and {a,b}==set(pair)
          and decision[3]==final[3]==b)
    if moves is not None:
        check(short==a and set(pair)=={row[0] for row in moves})
    transition = decision[2], final[2]
    check(transition in (('reject','close'),('accept','cancel'),('accept','confirm')))
    return b if transition==('accept','confirm') else a


def estimate(who, window, tick):
    policy, seed, records, packet = window
    if policy=='static':
        return base.estimate(who,window,tick)
    check(policy in ('phase','observable','ledger_phase','ledger_direct'))
    extended = policy in ('ledger_phase','ledger_direct')
    method = 'phase' if policy in ('phase','ledger_phase') else 'observable'
    try:
        state, _, _, service = monitor.check_inputs(who,records,tick)
        service_binding(who['operation'], service)
        grant = records[0]['reply']['answer']['grant']
        target = records[1]['reply']['answer']['target']
        moves = packet['movements']
        short = base.shortage(moves,target) if moves is not None else None
        if state=='conflict':
            effective, reason = None, 'conflict'
        elif extended:
            history = packet.get('history')
            effective = None if history is None else destination(
                history,who,target,grant,short,moves)
            reason = 'approval' if effective is not None else 'absent'
        elif moves is None:
            effective, reason = grant, 'fallback'
        elif short is None or (grant is not None and grant != short):
            effective, reason = None, 'disagreement'
        else:
            effective, reason = short, 'inventory'
        order = records[0]
        amended = dict(order,reply=dict(order['reply'],answer=dict(grant=effective)))
        ans = base.estimate(who,(method,seed,[amended,*records[1:]],None),tick)
        return dict(ans,policy=policy,evidence=reason)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return dict(valid=False, phases=list(monitor.PHASES), mechanism=None,
                    dependency=None, reason='invalid', facts=None, selected='a0',
                    policy=policy, evidence='invalid')
