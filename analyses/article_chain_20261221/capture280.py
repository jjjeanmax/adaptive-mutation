"""Two local programs per matched prior, including independent, untimed value probes."""
from base64 import b64decode, b64encode
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
import zlib

import capture278 as c
from capture278 import HERE, LAB, check
from phase_request_live_use import Invocation, compile_map, monitor, observe, estimate


OUT = HERE/'records280.zb64'
GROUP = HERE/'forecasts279b.json'
PREVIOUS = '99a5f2afcd2b446a7054bed9a6f2297c29adb1c807ec30d0aa4a9169f7b8e247'
MASKS = '7a976a40bf7605d9133eeb50c47419c1d7af8f356b10d49b9718a1dfda30c1dc'
FAULTS = ('lost','late','duplicate','other_invocation','wrong_code',
          'wrong_source','invalid_destination','other_valid_edge')
SEED = 28012


def primary(prefix, target, full, read):
    if (prefix < target) | full:
        weight = 1
    else:
        weight = 0
    data = read()
    return prefix + weight * data


def reverse(prefix, target, full, read):
    if (prefix >= target) & (full == 0):
        count = 4
    else:
        count = 5
    data = read()
    return prefix + count * data - data * 4


def deferred(prefix, target, full, read):
    data = read()
    if (prefix < target) | full:
        weight = 1
    else:
        weight = 0
    return prefix + weight * data


def neutral(prefix, target, full, read):
    if (prefix < target) | full:
        count = 4
        cancel = 3
    else:
        count = 7
        cancel = 6
    data = read()
    return prefix + count * data - data * cancel


RECEIVERS = (primary, reverse, deferred, neutral)


def pins():
    paths = (Path(__file__), HERE/'PLAN280.md', c.DEST, GROUP,
             Path(c.__file__), LAB/'phase_request_prefix_need.py',
             LAB/'phase_request_live_use.py')
    return {p.name:c.digest(p) for p in paths}


def inputs():
    check(c.digest(c.DEST) == PREVIOUS and c.digest(GROUP) == MASKS)
    pairs = json.loads(zlib.decompress(b64decode(c.DEST.read_bytes().strip(), validate=True)))
    a = json.loads(GROUP.read_bytes())['normal']['reason/150']
    masks = zlib.decompress(b64decode(a[0], validate=True))
    check(len(masks) == 7*675 and c.sha256(masks).hexdigest() == a[2])
    check(len(pairs['pairs']) == 450)
    for index, _, target, parts, entries in pairs['pairs']:
        baseline, _, _, _, enriched, grouped, _ = masks[(index-1)*7:index*7]
        # All are pre-existing, independent of the current function or its branch.
        for j, entry in enumerate(entries):
            scope = c.Scope('pair-'+str(index),'task','1','book','1','receiver')
            yield (index,j,scope,parts,entry[0][-1],entry[6],target,entry[1][0],
                   baseline,enriched,grouped)


def faults(base, expected, inv, model, observed, at):
    if not observed:
        return []
    e, = observed
    replacement, = [d for d,w in model.paths if d != e.destination]
    fresh = Invocation(inv.request, inv.code, inv.started)
    variants = [(), (e._replace(seen=at),), (e,e), (e._replace(owner=fresh),),
                (e._replace(code=inv.code.replace()),), (e._replace(source=0),),
                (e._replace(destination=1),), (e._replace(destination=replacement),)]
    return [estimate(base, expected, inv, model, case, at) for case in variants]


def transfer(page):
    return sum(tuple(v for v in page))


def unobserved(fn, prefix, target, full, page):
    stamps = []
    def read():
        arrived = now()
        value = transfer(page)
        stamps.append((arrived,now()))
        return value
    start = now()
    output = fn(prefix,target,full,read)
    end = now()
    (arrival,done), = stamps
    return (arrival-start,done-start,end-start),output


def one(fn, model, full, scope, parts, page, prefix, target, expected, base, enriched, grouped):
    records = []
    sink = {}

    def read():
        at = now()
        observed = tuple(events)
        obs = estimate(base,expected,inv,model,observed,at)
        # Keep the older candidates. A conflict with the task description
        # vetoes reliance on a narrower answer due only to grouping.
        gated = enriched if not obs.use or obs.conflict else grouped
        issued = now()
        msg = (req.token,obs,gated)
        token,decision,guarded = msg
        received = now()
        sink[token] = decision,guarded
        registered = now()
        value = transfer(page)
        done = now()
        records.append((at,observed,issued,received,registered,done))
        return value

    before, a = unobserved(fn,prefix,target,full,page)
    # Tool installation and static map are fixed per code. Per-call setup is timed.
    with monitor(fn.__code__):
        start = now()
        req = c.request(scope,parts,len(parts)-1,start)
        inv = Invocation(req,fn.__code__,now())
        with observe(inv) as events:
            output = fn(prefix,target,full,read)
            ended = now()
    after, b = unobserved(fn,prefix,target,full,page)
    (at,observed,issued,received,registered,done), = records
    decision,guarded = sink[req.token]
    edges = [(e.source,e.destination,e.seen-start) for e in observed]
    injected = faults(base,expected,inv,model,observed,at)
    # Paired intervention on the data only, once all observations are sealed.
    altered = [page[0]+1,*page[1:]]
    alternative = fn(prefix,target,full,lambda:transfer(altered))
    check(a == output == b)
    return (full,edges,decision,guarded,injected,before,after,
            [t-start for t in (inv.started,at,issued,received,registered,done,ended)],
            output,alternative)


def capture():
    before = pins()
    rng = Random(SEED)
    result = {}
    for fn in RECEIVERS:
        model = compile_map(fn.__code__)
        check((model is None) == (fn is deferred))
        runs = []
        for i,j,scope,parts,page,x,t,expected,base,enriched,grouped in inputs():
            order = [True,False]
            rng.shuffle(order)
            pair = [one(fn,model,full,scope,parts,page,x,t,expected,base,enriched,grouped)
                    for full in order]
            runs.append([i,j,pair])
        result[fn.__name__] = dict(mapping=model[1:] if model else None, records=runs)
    check(before == pins())
    return dict(pins=before, interpreter=sys.version.split()[0], faults=FAULTS,
                seed=SEED, trials=result, corporate=None, phase_accuracy=None)


if __name__ == '__main__':
    check(sys.argv[1:] == ['--write'] and not OUT.exists())
    raw = c.book.pack(capture())
    with OUT.open('xb') as f:
        f.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(c.digest(OUT))
