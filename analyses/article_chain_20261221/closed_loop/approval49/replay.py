"""Faults after the live run. No retiming, synthetic outcomes or policy effects."""
from collections import Counter
from copy import deepcopy
import json

from approval49 import audit, observer, run, independent, checkpoint
from disagreement48 import run as old, receiver_check
from ledger48 import observer as base
from reservation.sink import check


def load(engine, index):
    obs = engine.BASE/'observed' if engine is old else audit.OBS
    result = json.loads((obs.parent/'result.json').read_bytes())
    check(result['index']==index)
    return engine.load(obs,result['pin'],index)


def inputs(data):
    for i, ref in enumerate(data['truth'][1:]):
        order, service, receipt = data['calls'][14*i:14*i+3]
        who = order['reply']['identity']
        arm,seed,recs,packet = base.view(order,service,receipt)
        frame = data['issued'][2*i]
        check(frame['identity']==who)
        yield who,arm,seed,recs,packet,frame,ref['reference']


def history_faults(data):
    result = {}
    epoch = data['public']['inventory']['snapshot']
    anchor = checkpoint.Epoch.load(audit.OBS/'initial.sqlite',epoch)
    for who,arm,seed,recs,packet,frame,truth in inputs(data):
        if arm!='ledger_phase':
            continue
        def altered():
            yield 'intact',packet
            yield 'missing',dict(packet,history=None)
            h = packet['history']
            yield 'tail_lost',dict(packet,history=dict(h,events=h['events'][:-1]))
            yield 'foreign',dict(packet,history=dict(h,binding=dict(who,task=who['session'])))
            rows = deepcopy(h['events'])
            rows[2][2]='accept'
            rows[3][2]='cancel' if rows[3][2]=='confirm' else 'confirm'
            yield 'reversed',dict(packet,history=dict(h,events=rows))
        for mode, value in altered():
            def use(p):
                return observer.estimate(who,(p,seed,recs,value),frame['tick'])
            guarded = anchor.estimate(who,(arm,seed,recs,value),frame['tick'],epoch)
            answer = use(arm)
            if mode=='intact':
                check(guarded==answer==frame['answer'])
            direct = use('ledger_direct')
            phases = answer['phases']
            result.setdefault(mode,Counter()).update(
                n=1, correct=int(phases==[truth]), excluded=int(truth not in phases),
                checked_correct=int(guarded['phases']==[truth]),
                checked_excluded=int(truth not in guarded['phases']),
                checked_selected=int(guarded['selected']!='a0'),
                checked_rejected=int(not guarded['valid']),
                ambiguous=int(len(phases)!=1), selected=int(answer['selected']!='a0'),
                different_direct=int(direct['selected']!=answer['selected']),
                changed=int(frame['answer']['selected']!=answer['selected']))
    return result


def substitution():
    data = load(old, receiver_check.PINS['disagreement48'])
    result = {}
    previous_service = last_grant = None
    for who,arm,seed,records,moves,frame,truth in inputs(data):
        grant = records[0]['reply']['answer']['grant']
        def variants():
            if last_grant and grant and moves:
                check(last_grant not in {m[0] for m in moves})
                revised = deepcopy(records)
                revised[0]['reply']['answer']['grant']=last_grant
                yield 'order',revised
            if previous_service:
                revised = deepcopy(records)
                revised[1]['reply']['answer']['service']=previous_service
                yield 'service',revised
        for mode,rows in variants():
            for kind in ('phase','observable'):
                legacy = 'ledger_phase' if kind=='phase' else 'ledger_direct'
                before = old.estimate(who,(legacy,seed,rows,moves),frame['tick'])
                after = observer.estimate(who,(kind,seed,rows,dict(movements=moves)),frame['tick'])
                for version,ans in [('old',before),('new',after)]:
                    result.setdefault('/'.join((mode,kind,version)),Counter()).update(
                        n=1, valid=int(ans['valid']), singleton=int(len(ans['phases'])==1),
                        selected=int(ans['selected']!='a0'))
        previous_service = records[1]['reply']['answer']['service']
        if grant is not None:
            last_grant = grant
    return result


def report():
    data = load(audit,independent.INDEX)
    return dict(preceding=substitution(),current=history_faults(data))


if __name__=='__main__':
    actual = report()
    check(actual==json.loads((run.BASE/'replay.json').read_bytes()))
    print(json.dumps(actual,sort_keys=True))
