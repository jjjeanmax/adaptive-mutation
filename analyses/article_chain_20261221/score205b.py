"""Verify the paired receipts, replay the full observer and count strict deadlines."""
from collections import Counter, defaultdict
from statistics import median
import sys
from unittest.mock import patch

import live205b as m
from live205b import HERE, LIMIT, ALL, check, c, digest
from score205 import order_from, LIVE as PREVIOUS

LIVE = '5e922842d7e6af382c3a0eebbb0b80d9f12d8c0412cf2c9ff649c8d2e3141c9c'


def elapsed(t, z, start, base, valid):
    # A clock tie cannot prove that the client was ready before using the result.
    before = valid and t[6] < t[7]
    single = t[6]-t[0] < min(LIMIT, z[7]-z[0])
    whole = t[6]-start < min(LIMIT, z[7]-base)
    return dict(accepted=valid, tie=valid and t[6]==t[7], before_use=before,
                timely=before and single, whole=before and whole,
                both=before and single and whole,
                lost_only_to_tie=valid and not before and single and whole)


def checkpoints(t, z, start, base, packet):
    # Post-hoc decomposition only. A packet in memory is not a consumer decision.
    deadline = min(t[7], t[0]+LIMIT, start+LIMIT,
                   t[0]+z[7]-z[0], start+z[7]-base)
    entered, issued, _, collected = packet
    return dict(open_in_time=t[0]<deadline, entered_in_time=entered<deadline,
                issued_in_time=issued<deadline, collected_in_time=collected<deadline,
                service_in_time=t[4]<deadline, both_inputs_in_time=max(collected,t[4])<deadline,
                sampled_in_time=collected<=t[5]<deadline)


def earlier():
    check(digest(HERE/'live205.json')==PREVIOUS)
    result = Counter()
    for _,_,_,control,rows in c.read('live205')['records']:
        t,_,_,((entered,_,_),received) = rows[1]
        z = control[1][0]
        result.update(n=1,late_start=int(entered>=t[6]),
                      exhausted_at_start=int(entered-t[0]>=z[6]-z[0]),
                      received_before_use=int(received<t[6]))
    return result


def compare(models,calls,order,rows,name):
    # The replay compares values only. Keep the two original input clocks.
    full = m.live.Local(order.scope,*models)
    history = m.FirstRead(order.scope,m.CONSUMER)
    for w,(t,_,_,_,_,packet) in zip(calls,rows,strict=True):
        entered,issued,answers,received = packet
        tick = entered if name=='serial' else t[0]
        check(t[0]<=entered<=issued<=received)
        with patch.object(m.old.live201,'clock',lambda:tick+1):
            mask = full.estimate(w,tick,False)[2][2]
        full.close(w,tick+2)
        field = m.Intake(m.Query(w.request,w.session,w.resource,'GET'),w.service)
        prev, = history.begin(t[0],(field,),complete=True)
        check(list(prev.alternatives(mask,t[0],order,trusted=True))==answers)
        check(history.close((m.Link(w.request,w.session),),{w.request:200},
                            {w.request:True},verified=True))


def challenged(calls,order,t,packet):
    # Replays of the end check. They do not measure live detection of a revocation.
    _,_,answers,received = packet
    cases = dict(missing=(None,True), cancelled=(order,False),
                 expired=(order._replace(expires=t[5]),True),
                 stale=(order._replace(scope=(*order.scope[:2],2)),True),
                 after_start=(order._replace(received=t[0]),True),
                 unconfirmed=(order,None))
    for other,current in cases.values():
        check(m.at_use(*calls,t[0],received,t[5],tuple(answers),other,m.CONSUMER,
                       current=current)==ALL)
    return {k:1 for k in cases}


def audit_rows(doc):
    check(doc['pins']==m.pins() and tuple(doc['names'])==m.NAMES)
    models = m.engine()
    check(tuple(doc['masks'])==m.compile_pair(models))
    scores = defaultdict(Counter)
    samples = defaultdict(list)
    faults = defaultdict(Counter)
    prior = 0
    for i,((n,reverse,rep),(pair,runs)) in enumerate(
            zip(m.old.design(),doc['records'],strict=True)):
        h = (1,0) if reverse else (0,1)
        scope = f's{i}',f't{i}',1
        calls = tuple(m.Work(*scope,str(i*2+j),s,j) for j,s in enumerate(h))
        check(list(map(list,calls))==pair and len(runs)==4)
        base,_,control = runs[0]
        for j in range(4):
            k = (rep+j)%4
            name = m.NAMES[k]
            start,record,rows = runs[k]
            check(prior<=start<=rows[0][0][0] and len(rows)==2)
            prior = start
            if k:
                order = order_from(record)
                check(order[:6]==(scope,scope[0],calls[0].request,calls[1].request,h,m.CONSUMER))
                check(start<=order.received<rows[0][0][0] and order.expires==start+LIMIT)
                compare(models,calls,order,rows,name)
            else:
                check(record is None)
            for r,(t,size,total,accepted,had,packet) in enumerate(rows):
                check(len(t)==9 and all(type(x) is int for x in t)
                      and prior<=t[0] and sorted(t)==t)
                check(size==n and total==sum(v%13+1 for v in range(n)))
                prior = t[-1]
                if not k:
                    check(packet is None and had is False and accepted==ALL)
                    continue
                z = control[r][0]
                entered,issued,answers,received = packet
                check(had is (received<=t[5]))
                if r:
                    check(entered>=rows[0][0][-1] and received>=rows[0][-1][-1])
                    check(t[0]-rows[0][0][0]<=LIMIT)
                actual = ALL
                if r and had:
                    actual = m.at_use(*calls,t[0],received,t[5],tuple(answers),
                                      order,m.CONSUMER,current=True)
                check(accepted==actual)
                fresh = order.received<t[0] and t[7]<order.expires
                valid = accepted==1 and fresh
                if valid:
                    faults[name].update(challenged(calls,order,t,packet))
                measures = elapsed(t,z,start,base,valid)
                measures.update(checkpoints(t,z,start,base,packet))
                measures.update(replayed=1, n=1, sampled=had, at_use_expired=not fresh,
                                received_before_use=received<t[7], before_limit=received-t[0]<LIMIT,
                                stale_accepted=accepted==1 and not fresh,
                                lost_on_recheck=bool(r and had and answers[-1]==1 and actual!=1),
                                late_start=entered>=t[7], computed_q0=answers[-1]==1,
                                wrong_description=answers[2]==2)
                for tag in (f'{name}/{r}', f'{name}/{r}/{n}'):
                    scores[tag].update({k:int(v) for k,v in measures.items()})
                    for label,value in [('processing',issued-entered),('paired',z[7]-z[0]),
                                        ('prepare',rows[0][0][0]-start),('time',t[6]-t[0]),
                                        ('total',t[6]-start),('paired_total',z[7]-base),
                                        ('collected',received-t[0])]:
                        samples[tag+'/'+label].append(value)
            if k:
                prior = max(prior,rows[-1][-1][-1])
    return dict(counts=scores, rejected_on_replay=faults,
                median_ns={k:median(v) for k,v in samples.items()})


def audit():
    check(digest(HERE/'live205b.json')==LIVE)
    return dict(live=LIVE,earlier=earlier(),**audit_rows(c.read('live205b')),
                independent_incidents=None)


if __name__=='__main__':
    m.save('score205b',audit(),sys.argv[1:])
