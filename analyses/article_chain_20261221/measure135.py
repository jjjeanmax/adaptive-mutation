"""Online HTTP-receipt replay. Input path has no dependency on client returns or truth."""
from base64 import b64encode, b64decode
from hashlib import sha256
from pathlib import Path
import json
import random
import sys
import time
import zlib

import prepare135 as p
from prepare135 import HERE, MODEL, N, Reading, pack, digest, read, check, save

MODES = ('clean','single','bursts')
SETS = ('test','r04','r06')
PIN = 'f6e6cf3b16c79a9830bde0bda35b1783d785e42c0e9c5f9f912573a573d6ef50'


def name(part, mode):
    check(mode in MODES and part in SETS)
    return ('r05' if part == 'test' else part)+'_'+mode+'135'


def metadata(part, mode):
    import phase_archive82 as earlier
    model = read(MODEL)
    check(model['files']==p.pins() and digest(HERE/(MODEL+'.json'))==PIN)
    return dict(part=part, mode=mode, model=PIN, capture=digest(Path(__file__)),
                source=earlier.PIN if part=='r04' else p.ref.ARCHIVES['r05' if part=='test' else part][1],
                loader=digest(HERE/'phase_archive82.py'), columns=model['columns'])


def observed(row, mode, rng):
    check(mode in MODES)
    lost = mode=='bursts' and rng.random()<.1
    for _,i,e in p.events(row):
        if mode=='single':
            lost = rng.random()<.1
        if not lost:
            yield i, e
        if mode=='bursts' and rng.random() < (.2 if lost else 1/45):
            lost = not lost


def coded(v):
    return b64encode(zlib.compress(pack(v),9)).decode('ascii')


def unpack(value):
    return json.loads(zlib.decompress(b64decode(value,validate=True)))


def decoded(tape):
    raw = unpack(tape[1])
    check(sha256(pack([tape[0],raw])).hexdigest()==tape[2])
    return raw


def run(row, mode, rng, model, cutoffs):
    model.reset()
    service, obj = {}, {}
    h = sha256()
    costs = []
    guesses = []
    for _,event in observed(row,mode,rng):
        start = time.perf_counter_ns()
        wire = pack(p.encode(event, service, obj))
        r = Reading(*json.loads(wire))
        answer = model.update(r,complete=True,cutoffs=cutoffs)
        reply = pack((r.at, answer))
        stamp, answers = json.loads(reply)
        check(stamp==r.at and len(answers)==len(N))
        elapsed = time.perf_counter_ns()-start
        check(elapsed>0 and model.prefix.valid)
        h.update(wire)
        h.update(reply)
        costs.append(elapsed)
        guesses.append(answers)
    # Store only local computation times and estimates. No event fields or identifiers.
    payload = [costs, guesses]
    return [h.hexdigest(), coded(payload), sha256(pack([h.hexdigest(),payload])).hexdigest()]


def capture(folder, part, flags):
    rows = p.partition(folder,part)
    spec = read(MODEL)
    weights = p.load(spec)
    cutoffs = tuple(v['cutoff'] for v in spec['validation'])
    for k,mode in enumerate(MODES):
        meta = metadata(part,mode)
        stem = name(part,mode)+'_trace'
        previous = None if flags else read(stem)
        if previous is not None:
            check(previous['meta']==meta and len(previous['runs'])==len(rows))
        out = []
        rng = random.Random(1350000+100*SETS.index(part)+k)
        for i,row in enumerate(rows):
            tape = run(row, mode, rng, weights, cutoffs)
            if previous is not None:
                saved = previous['runs'][i]
                check(saved[0]==tape[0] and decoded(saved)[1]==decoded(tape)[1])
            out.append(tape)
        if flags:
            save(stem,dict(meta=meta,runs=out),flags)
        else:
            print(stem,'reproduced',flush=True)


if __name__ == '__main__':
    root, part, *flags = sys.argv[1:]
    check(flags in ([],['--write']) and part in SETS)
    capture(Path(root),part,flags)
