"""Reproduce the observed ticks from original service replies, nonces and local clock samples."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_ownership as trial, serial_journal, run
from .eve_serial_score import summary
from ..evaluate import require, natural, pinned

ROOT = Path(__file__).with_name('eve_ownership_measured')
HASHES = {
    'calls.jsonl':'dfc64951e01debaf7e3baa6b83cfc620e3b71792904288f4543e96cb9f2b54b0',
    'clock.json':'c8887a189e39cb9eab06b0644acbda729046e9f1ac4b06d8e45c1f9dae7636ed',
    'journal.jsonl':'9f34cb152223743439c89d393437e181851b355cefbd3cdbbfe77fcb9b8e7dd5',
    'ticks.jsonl':'4034f39a6df8d9ecc9621b8f88ad52bb450e7ee23d7869d087ab6a1bc462d00f',
}


def load(root=ROOT):
    data = {n:pinned(root/n,pin) for n,pin in HASHES.items()}
    return [run.parse(data[n]) if n.endswith('.json') else [run.parse(x) for x in data[n].splitlines()]
            for n in HASHES]


def equal(left,right):
    return json.dumps(left,sort_keys=True,allow_nan=False)==json.dumps(right,sort_keys=True,allow_nan=False)


def reproduce(calls, clock, ticks, plan, *, recovery=None, repeats=()):
    require(set(clock)=={'domain','times','ids','plan'} and clock['plan']==(recovery or trial).PLAN
            and clock['domain'].startswith(('QPC/','CLOCK_MONOTONIC/')), 'wrong clock or plan')
    times = clock['times']
    require(times and all(map(natural,times)) and times==sorted(times),'nonmonotone clock')
    sample,nonce,actions,expected = map(iter,(times,clock['ids'],calls,ticks))
    repeated = iter(repeats)

    def now():
        return next(sample)

    def uid():
        return next(nonce)

    def call(key,op,nonce=None,**extra):
        request = dict(op=op,session=key[1],task=key[5],nonce=nonce or uid(),**extra)
        actual = next(actions)
        require(equal(request,actual['request']) and actual['sent_ns']==now()
                and actual['arrived_ns']==now(),'mismatched action or clock sample')
        return actual

    def save(name,row):
        require(name in ('ticks','repeat') and equal(next(expected if name=='ticks' else repeated),row),
                'unreproducible binding decision')

    try:
        trial.collect(clock['domain'],now,call,uid,save,lambda tick:None,plan,
                      recovery=recovery.repeat if recovery else None)
    except StopIteration:
        raise ValueError('incomplete replay') from None
    end = object()
    require(all(next(stream,end) is end for stream in (sample,nonce,actions,expected,repeated)),
            'extra trial records')


def score(calls, clock, journal, ticks):
    totals = serial_journal.verify(calls,journal,with_inspection=True)
    plan = list(trial.schedule())
    require(totals['sessions']==len(plan) and len(ticks)==len(plan)*4,'incomplete series')
    reproduce(calls,clock,ticks,plan)
    results, delays = {}, []
    for mode in trial.MODES:
        selected = [x for x in ticks if plan[x['index']][0]==mode]
        outcomes = {arm:Counter(accepted_correct=0,accepted_incorrect=0,withheld_correct=0,withheld_incorrect=0,
                                expired=0,late=0) for arm in trial.ARMS}
        reasons = {arm:Counter() for arm in trial.ARMS}
        times = []
        for x in selected:
            pos = x['index']*26+(x['version']-1)*12+x['lane']
            origin = journal[pos]
            require(origin['op']=='begin' and origin['task']==x['row']['task_id']
                    and x['returned_ns'] < calls[pos+6]['sent_ns'],'wrong owner or late observation window')
            correct = x['token']==origin['operation']
            elapsed = x['returned_ns']-calls[pos]['sent_ns']
            times.append(elapsed)
            for arm,check in x['results'].items():
                require(not check['automatic_defender_action_authorized'],'intervention in passive mode')
                status = check['status']
                phase = check['owner_phase']
                require((phase is not None)==(status=='current')
                        and (phase is None or x['row']['phases']==[phase]),'inconsistent admission')
                name = ('accepted_' if phase else 'withheld_')+('correct' if correct else 'incorrect')
                outcomes[arm][name] += 1
                outcomes[arm]['late'] += int(elapsed>trial.s.BUDGET)
                outcomes[arm]['expired'] += int(status=='expired')
                reasons[arm][status] += 1
        results[mode] = dict(delivery_ns=summary(times),outcomes=outcomes,reasons=reasons)
        delays.extend(times)
    return dict(plan=trial.PLAN,collector='fcc057cc12f06d1fad75b256ffc052b480cb394f',pins=HASHES,
                workload=totals,delivery_ns=summary(delays),by_mode=results,budget_ns=trial.s.BUDGET,
                scope='task to operation binding under simulated adapter faults, no attack labels')


if __name__=='__main__':
    report = score(*load())
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())),'binding comparison changed')
        print('task operation ownership comparison reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
