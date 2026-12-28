"""Seal the actual local execution, the receiver's evidence and paired durations."""
from base64 import b64encode,b64decode
from pathlib import Path
import struct
import sys
import zlib
from time import perf_counter_ns as now

import live258c as old
from live258c import (a, job, HERE, check, MAX_AGE, WIDTH, SUM, Manifest,
                      Observation, Snapshot, verify_or_write)
from phase_request_linear_receiver import Receiver, evaluate

DEST = HERE/'records258d.json'
FAULTS = ('no_program','change','restore','foreign','repeat','expired','wrong_order',
          'wrong_groups')
FORMAT = struct.Struct('<8Q3IB'+'bbBI'*(1+len(FAULTS)))


def pins():
    paths = (Path(__file__),Path(old.__file__),HERE/'PLAN258D.md',
             a.LAB/'phase_request_linear_receiver.py')
    return old.pins() | {f.name:a.c.digest(f) for f in paths}


def build(groups,order,action):
    w = old.declaration(groups,order,action)
    i,j = order[:2]
    steps = [(i,w[i],j,w[j])]
    for k,index in enumerate(order[2:],2):
        steps.append((WIDTH+k-2,1,index,w[index]))
    # Add and then cancel one operand, identically in all variants.
    for sign in (1,-1):
        steps.append((WIDTH+len(steps)-1,1,i,sign))
    return tuple(steps)


def altered(frame,groups,order,action):
    alternative = build(groups,order,(action+1)%3)
    wrong = list(groups)
    i,j = order[0],order[-1]
    wrong[i],wrong[j] = wrong[j],wrong[i]
    different = frame.program._replace(
        observation=frame.program.observation._replace(data=alternative))
    for fault in FAULTS:
        case = frame
        if fault=='no_program':
            case = frame._replace(program=None)
        elif fault=='wrong_order':
            # Silent alteration of the task order to match the implemented formula.
            guide = old.declaration(groups,order,action)
            case = frame._replace(order=frame.order._replace(
                observation=frame.order.observation._replace(data=guide)))
        elif fault=='wrong_groups':
            case = frame._replace(groups=frame.groups._replace(
                observation=frame.groups.observation._replace(data=tuple(wrong))))
        yield fault,case,different


def stress(frame,prior,groups,source,order,action,start,cut):
    key = frame.key
    other = key[:1]+(3-key[1],)+key[2:]
    for name,case,different in altered(frame,groups,order,action):
        r = Receiver(case)
        ticket = r.offer(start,cut,prior)
        moment = cut+1
        if name in ('change','restore'):
            r.replace(frame._replace(program=different))
            if name=='restore':
                r.replace(frame)
        if name=='repeat':
            r.take(ticket,key,moment)
        if name=='expired':
            moment = start+MAX_AGE
        result = r.take(ticket,other if name=='foreign' else key,moment)
        # Losing the evidence does not stop the independent numeric control.
        value = (evaluate(frame.program.observation.data,source)
                 if name=='no_program' else r.compute(source))
        yield (*result[:3],value)


def collect_one(key,prior,groups,source,order,action):
    steps = build(groups,order,action)
    t0 = now()
    before = evaluate(steps,source)
    dt1 = now()-t0
    start = now()
    docs = []
    for role,content in zip(('order','groups','program'),(SUM,groups,steps),strict=True):
        obs = Observation(key,now(),now(),start+MAX_AGE,content)
        docs.append(Manifest(role,1,obs))
    frame = Snapshot(key,(1,1,1),*docs)
    available = frame.program.observation.received
    r = Receiver(frame)
    cut = now()
    ticket = r.offer(start,cut,prior)
    issued = now()
    result = r.take(ticket,key,now())
    accepted = now()
    applied = now()
    value = r.compute(source)
    finish = now()
    t0 = now()
    after = evaluate(steps,source)
    dt2 = now()-t0
    check(before==value==after)
    times = (available,cut,issued,accepted,applied,finish)
    faults = stress(frame,prior,groups,source,order,action,start,cut)
    return FORMAT.pack(*(t-start for t in times),dt1,dt2,before,value,after,prior,*result[:3],value,
                       *(v for row in faults for v in row))


def unpack(info):
    raw = zlib.decompress(b64decode(info['packed'],validate=True))
    check(a.pin(raw)==info['raw_sha256'] and len(raw)==info['n']*FORMAT.size)
    for row in FORMAT.iter_unpack(raw):
        check(row[8]==row[9]==row[10] and 1<=row[11]<=63)
        yield row[:6],row[6:8],row[8],row[11],tuple(zip(*[iter(row[12:])]*4,strict=True))


def collect():
    metadata = pins()
    raw = bytearray()
    for key,prior,groups,source,order,variants in job.cases():
        for action in variants:
            raw.extend(collect_one(key,prior,groups,source,order,action))
    info = dict(pins=metadata,packed=b64encode(zlib.compress(raw,9)).decode('ascii'),
                raw_sha256=a.pin(raw),n=14532,faults=list(FAULTS),
                corporate=None,archive_delivery=None)
    check(sum(1 for _ in unpack(info))==info['n'] and metadata==pins())
    return info


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'])
    print(verify_or_write(DEST,collect(),True))
