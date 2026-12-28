"""Passive replay. Only previously returned channel markers, no current label."""
from base64 import b64encode, b64decode
from collections import Counter
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import fit256 as fit
from fit256 import HERE, a, h, check, verify_or_write, MODEL
from phase_request_handler_history import handler
from phase_request_return_rank import (History, METHOD, COUNT, Phase, options, advance,
                                       select, region)

DEST = HERE/'forecasts256.json'
ARMS = ('base50', 'rank50', 'base81', 'rank81', 'base_set', 'rank_set',
        'coarse50', 'lost50')
MODES = ('clean', 'both_bursts')
SOURCE = HERE/'sealed222.json'
LINKED = HERE/'sealed222c.json'
QUANTUM = 10_000_000


def pins():
    paths = (Path(__file__), HERE/'PLAN256.md', HERE/'fit256.py',
             a.LAB/'phase_request_return_rank.py', MODEL, fit.OUT, SOURCE, LINKED,
             a.LAB/'phase_request_two_lines.py', a.LAB/'phase_request_handler_history.py')
    return {f.name:a.c.digest(f) for f in paths}


def evaluate(model, cuts, frame):
    choices = options(*frame)
    coarse = options(*frame, quantum=QUANTUM)
    x = model.scores(choices, frame[-1], False)
    y = model.scores(choices, frame[-1])
    z = model.scores(coarse, frame[-1])
    # Suppress the new timing channel on both lines while preserving the original
    # confirmation that each earlier call has returned and its semantic history.
    blank = {(tuple(t._replace(received=-1, pauses=()) for t in s)) for s in frame[0]}
    absent = model.scores(options(blank, *frame[1:]), frame[-1])
    check(x == absent)
    return (select(x, 50), select(y, 50), select(x, 81), select(y, 81),
            region(x, cuts[0]), region(y, cuts[1]), select(z, 50), select(absent, 50))


def hidden(events, returns, i, mode):
    """Match only prior acknowledgements. Neither the new nor the old key
    of this request enters its prediction. Equal-time peers cannot interact.
    """
    live, receipts, sites = {}, {}, {}
    idx = 0
    loss = iter(a.ARCH.m.losses(sys.maxsize, mode.removeprefix('both_'), i))
    for at, group in groupby(events, lambda row: row[0]):
        while idx < len(returns) and returns[idx][0] < at:
            ts, token = returns[idx]
            receipts[token] = ts
            idx += 1
        pending = []
        states = []
        for prior, token in live.values():
            stamp = receipts.get(token, -1)
            check(stamp < at)
            states.append(prior._replace(received=stamp))
        check(len(states) <= 2)
        pair = tuple((states+[History(), History()])[:2])
        for _, call, closed in group:
            token, before, (site, path), verb = call
            site = sites.setdefault(site, len(sites))
            missing = next(loss)
            kind = 0 if missing else handler(verb, path)
            yield (pair,), at, verb, site, kind
            pending.append((token, before, closed, missing, verb, site, kind))
        for token, before, (after, status), missing, verb, site, kind in pending:
            prior, old = live.pop(before, (History(), None))
            check(after not in live)
            stamp = receipts.get(old, -1)
            mark = 0 if missing else 1 if 200 <= status < 300 else 2
            record = advance(prior._replace(received=stamp), at,
                             (METHOD[verb], mark, site*COUNT+kind), 0)
            live[after] = record, token
            check(len(live) <= 2)


def frames(rec, part, index, mode):
    if part == 'r08b':
        returns = [(round(c['time_s']*1e9), c['actual_response_binding']['request_id'])
                   for c in rec['clients']]
        check(all(l[0] <= r[0] for l, r in zip(returns, returns[1:])))
        yield from hidden(a.ARCH.m.incoming(rec), returns, index, mode)
    else:
        for _, frame in fit.frames(h.timed(rec), index, mode):
            yield frame


def unpack(info, width=len(ARMS)):
    buf, n, digest = info
    raw = zlib.decompress(b64decode(buf, validate=True))
    check(a.pin(raw) == digest and len(raw) == n*width and all(0 < x <= 63 for x in raw))
    return list(zip(*[iter(raw)]*width, strict=True))


def capture(folder, root):
    stamp = pins()
    cfg = json.loads(fit.OUT.read_bytes())
    check(cfg['model222'] == stamp[MODEL.name] and cfg['script'] == stamp['fit256.py']
          and cfg['inference'] == stamp['phase_request_return_rank.py'])
    model = Phase(json.loads(MODEL.read_bytes()), cfg['owner'])
    old = json.loads(SOURCE.read_bytes())
    other = json.loads(LINKED.read_bytes())
    raw = {}
    for part in ('r08b', *a.PARTS):
        source = a.ARCH.m.source(root) if part == 'r08b' else a.source(folder, part)
        stats = Counter()
        for i, rec in enumerate(source):
            for mode in MODES:
                name = f'{part}/{i}/{mode}'
                data = [evaluate(model, cfg['cuts'], event) for event in frames(rec,part,i,mode)]
                if part == 'r08b':
                    gold, k = other, f'{i}/{mode}'
                    common, fixed = 'kind_hidden_common', 'kind_hidden_fixed'
                else:
                    gold, k = old, name
                    common, fixed = 'common', 'fixed'
                cols = gold['methods']
                baseline = unpack(gold['jobs'][k], len(cols))
                check(len(data) == len(baseline))
                check(all(x[0] == y[cols.index(common)] and x[2] == y[cols.index(fixed)]
                          for x, y in zip(data, baseline, strict=True)))
                payload = bytes(v for row in data for v in row)
                raw[name] = [b64encode(zlib.compress(payload, 9)).decode('ascii'),
                             len(data), a.pin(payload)]
                stats[mode] += len(data)
        check(stats == dict.fromkeys(MODES, 6088 if part == 'r08b' else a.N[part]))
        print(part, stats, flush=True)
    check(pins() == stamp)
    return dict(pins=stamp, arms=ARMS, modes=MODES, records=raw, delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 3 or sys.argv[3:] == ['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1]), Path(sys.argv[2])), len(sys.argv)==4))
