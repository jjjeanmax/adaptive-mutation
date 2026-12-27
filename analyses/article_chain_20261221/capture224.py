"""Freeze passive decisions before attaching any evaluation labels."""
from base64 import b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import fit224 as f
from fit224 import a, check, HERE, MODEL, MODES, OrderHistory, OrderPhase, verify_or_write
import capture222 as short
import capture223 as linked
from phase_request_handler_history import HandlerPhase, WIDTH
from phase_request_order_bands import ordered

LOCK = 'c291d93aca515f4daeb5cfa1981d70fb2ac16bc649bd0cf292b70ce18db97729'
SEAL = HERE/'sealed224.json'
CUTS = ('fixed','common')
METHODS = tuple(name+'_'+cut for name in ('base',*MODES) for cut in CUTS)
SEEN = ('new','partial','seen','unbound')


def pins():
    paths = (Path(__file__),HERE/'PLAN224.md',HERE/'fit224.py',MODEL,
             a.LAB/'phase_request_order_bands.py',HERE/'capture223.py',
             HERE/'capture222.py',HERE/'fit222.py',HERE/'capture221.py',
             HERE/'fit221.py',short.SEAL)
    return dict(inherited=linked.pins(),added={x.name:a.c.digest(x) for x in paths})


def models():
    data = json.loads(MODEL.read_bytes())
    check(verify_or_write(MODEL,data,False)==LOCK)
    return [OrderPhase(data[name]) for name in MODES]


def training(folder):
    # Phase input membership only. Outcomes and frequencies are never looked up.
    known = set()
    for _,_,options,lane,_ in f.visits(folder,'train'):
        known.update(pair[lane] for pair in options if pair[lane] is not None)
    check(len(known)==json.loads(MODEL.read_bytes())['ordered']['sizes'][2])
    return known


def novelty(options,known):
    flags = {x in known for pair in options for x in pair if x is not None}
    return 3 if not flags else (1 if len(flags)==2 else 2*int(True in flags))


def narrow(options):
    return {tuple(None if x is None else x[:WIDTH] for x in pair) for pair in options}


def record(options,kind,predictors,known,base,expected):
    out = list(base.decisions(narrow(options),kind)[1:3])
    check(tuple(out)==tuple(expected))
    for model in predictors:
        out.extend(reversed(model.decisions(options,kind)))
    return bytes([*out,novelty(options,known)])


def encode(raw):
    job = short.encode(raw)
    check(len(raw)%(len(METHODS)+1)==0)
    job[1] = len(raw)//(len(METHODS)+1)
    return job


def decode(job):
    body,n,digest = job
    raw = zlib.decompress(b64decode(body,validate=True))
    width = len(METHODS)+1
    check(a.pin(raw)==digest and len(raw)==n*width)
    rows = list(zip(*[iter(raw)]*width,strict=True))
    check(all(0<=row[-1]<len(SEEN) and all(0<x<64 for x in row[:-1]) for row in rows))
    return rows


def lines(folder,known,base,predictors):
    prior = json.loads(short.SEAL.read_bytes())
    check(prior['pins']==short.pins() and prior['methods']==list(short.METHODS))
    for part in a.PARTS:
        totals = Counter()
        for i,rec in enumerate(a.source(folder,part)):
            events = list(f.p.timed(rec))
            for mode in f.p.MODES:
                key = f'{part}/{i}/{mode}'
                old = short.decode(prior['jobs'].pop(key))
                expected = zip(*[iter(old)]*len(short.METHODS),strict=True)
                output = bytearray()
                tracker = OrderHistory()
                for (_,kind,options),row in zip(f.p.examples(events,i,mode,tracker),expected,strict=True):
                    output.extend(record(options,kind,predictors,known,base,row[2:4]))
                check(tracker.reason is None)
                job = encode(output)
                totals[mode] += job[1]
                yield key,job
        check(totals==dict.fromkeys(f.p.MODES,a.N[part]))
        print(part,totals['clean'],flush=True)
    check(not prior['jobs'])


def tasks(root,known,base,predictors):
    old = linked.previous()
    tracker = linked.TaskModel(json.loads(short.MODEL.read_bytes()))
    for i,rec in enumerate(linked.f.m.source(root)):
        rows = linked.f.m.incoming(rec)
        for mode in linked.MODES:
            key = f'{i}/{mode}'
            expected = linked.prior.decode(old[key])
            _,_,states = linked.replay(rows,i,mode,tracker,expected)
            raw = bytearray()
            for ((verb,svc,kind),hist,_),answers in zip(states,expected,strict=True):
                options = set() if hist is None else {(ordered(hist,verb,svc,kind),None)}
                raw.extend(record(options,kind,predictors,known,base,answers[:2]))
            yield 'r08b/'+key,encode(raw)


def freeze(folder,root):
    stamp = pins()
    known = training(folder)
    base = HandlerPhase(json.loads(short.MODEL.read_bytes()))
    predictors = models()
    jobs = dict(tasks(root,known,base,predictors))
    jobs.update(lines(folder,known,base,predictors))
    check(stamp==pins() and len(jobs)==1644)
    return dict(pins=stamp,jobs=jobs,methods=list(METHODS),membership=list(SEEN),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = freeze(Path(sys.argv[1]),Path(sys.argv[2]))
    print(verify_or_write(SEAL,result,len(sys.argv)==4))
