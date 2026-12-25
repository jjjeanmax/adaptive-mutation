"""Replay both observation flags from the same raw r04 requests. No truth input."""
from hashlib import sha256
from pathlib import Path
import sys
import time

import old127 as a
from old127 import o, z, HERE, sha, require, STEP
import measure127b as b
from phase_local_pause import LocalPause, NAMES

KEYS = ('fresh', *NAMES, 'aged_fresh', *('aged_'+k for k in NAMES))


class SourceTap:
    """Observe the original worker's source flag without changing its decision."""
    def __init__(self, base):
        self.base = base
        self.observed = None

    def update(self, row):
        answer = self.base.update(row)
        self.observed = answer['source'] == 'observed'
        return answer

    def __getattr__(self, key):
        return getattr(self.base, key)


def inputs(mode):
    base, meta = a.source(mode)
    path = HERE/(mode+'127b_trace.json')
    old = z.read(path.stem)['r04']
    require(old['meta'] == b.pins('r04',mode)
            and sha(path) == {'single':'118ca80174be24727c30597a690a2a892dbe770a6d496ce0e25cd1ef9cf2f12a',
                              'bursts':'5f409eebfa482155d1b63223d8840a269e944df1ee90d3a588b35e9729fd4002'}[mode]
            and len(old['runs']) == len(base), 'prior comparison')
    pins = dict(archive=meta['archive'], mode=mode, baseline=meta['previous'],
                proxy=sha(path), names=list(KEYS),
                files={p:sha(HERE/p) for p in ('live127.py','PLAN127C.md','old127.py',
                                               'oldscore122.py','measure127b.py')})
    return base, old['runs'], pins


def check(row, choices):
    require(type(row) is list and len(row) == len(KEYS)+2
            and all(type(x) is bool for x in row[:2])
            and all(type(x) is int and x in range(7) for x in row[2:]), 'wire values')
    observed, proxy, fresh = row[:3]
    require(fresh == choices[a.FRESH] and row[6] == (fresh if proxy else 6), 'base code')
    for flag, values in ((observed,row[3:6]), (proxy,row[7:])):
        require(all(v in (fresh,0,6) for v in values) and (flag or values == [6]*3),
                'unobserved or unsupported decision')


def verify(stream, prior, comparison, saved):
    baseline, _ = a.s.reconstruct(prior, stream)
    sign, packed, times, seal = saved
    require(sha256(o.pack(saved[:3])).hexdigest() == seal, 'clock seal')
    codes, costs = o.decode(packed), o.decode(times)
    digest = sha256()
    args = []
    last = -1
    for msg, (cut,_,choices), row, elapsed in zip(stream,baseline,codes,costs,strict=True):
        check(row, choices)
        expected, last = a.request(msg, choices[a.FRESH], last)
        require(type(elapsed) is int and elapsed > 0 and msg[0]['tick']*STEP == cut
                and row[1] == expected[-1], 'cost or proxy')
        args.append(expected)
        digest.update(o.pack(msg))
        digest.update(o.pack([*choices, row]))
    require(digest.hexdigest() == sign, 'input or baseline drift')
    legacy, _ = b.unpack(comparison, args)
    require(legacy == [row[7:] for row in codes], 'proxy replay changed')
    return codes, costs


def run(worker, stream):
    direct, aged = LocalPause(), LocalPause()
    last = -1
    codes, costs = [], []
    digest = sha256()
    for msg in stream:
        start = time.perf_counter_ns()
        wire = o.pack(msg)
        request = z.parse(wire)
        header, frame = request
        worker.base.observed = None
        answer = worker.update(request)
        o.check(answer, header)
        choices = answer[3:]
        observed = worker.base.observed
        fresh = choices[a.FRESH]
        args, last = a.request(request, fresh, last)
        proxy = args[-1]
        new = direct.step(header['tick'], header['events'], frame, fresh, observed)
        old = aged.step(*args)
        row = [observed,proxy,fresh,*new,fresh if proxy else 6,*old]
        response = o.pack([*choices,row])
        received = z.parse(response)
        require(received[:-1] == choices and received[-1] == row, 'delivery')
        check(received[-1], choices)
        costs.append(time.perf_counter_ns()-start)
        codes.append(row)
        digest.update(wire)
        digest.update(response)
    require(direct.base.valid and aged.base.valid, 'damaged frame')
    return a.seal(digest.hexdigest(), codes, costs)


def measure(root, mode, write):
    path = HERE/(mode+'127c_trace.json')
    require(not (write and path.exists()), 'destination')
    base, comparison, pins = inputs(mode)
    prev = None if write else a.load(path.stem,pins)
    records = o.earlier.read(root)
    out = []
    with o.earlier.threadpool_limits(limits=1):
        engine = o.Worker()
        engine.base = SourceTap(engine.base)
        for i,(stream,prior,other) in enumerate(zip(o.streams(records,mode),base,comparison,strict=True)):
            item = run(engine,stream)
            verify(stream,prior,other,item)
            if not write:
                verify(stream,prior,other,prev[i])
                require(item[:2] == prev[i][:2], 'different decision')
            out.append(item)
            if len(out)%24 == 0:
                print(mode,len(out),flush=True)
        engine.closed()
    require(len(out) == 72 and pins == inputs(mode)[2], 'inputs drifted')
    if write:
        with path.open('xb') as f:
            f.write(o.pack(dict(pins,runs=out)))
    print(sha(path))


if __name__ == '__main__':
    folder, schedule, *flags = sys.argv[1:]
    require(flags in ([],['--write']), 'flags')
    measure(Path(folder),schedule,bool(flags))
