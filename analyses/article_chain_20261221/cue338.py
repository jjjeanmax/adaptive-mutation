"""Passive prefix audit. No simulated request, no connection, no new labels.

Use the same visible lanes and current operation class as in 335.
Count three consecutive session opens before the decision. Include the
current method, never its response. Compare to exclusion of q0 by guard.
"""
from collections import Counter, defaultdict, deque
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from directory338 import last, old, cap, D, digest, check, metadata
from phase_request_handler_history import OPEN, handler


def evidence(past):
    run = 0
    for bit in past:
        run = run+1 if bit else 0
        if run >= 3:
            return True
    return False


def observe(stats, q, flags, actor):
    for k, value in flags.items():
        stats[k+'/q'+str(q)].update(n=1, flag=int(value is True), without=int(value is None))
        if q == 0:
            stats[k+'/'+actor].update(n=1, flag=int(value is True), without=int(value is None))


def flags(mask, seq):
    return {'open3': evidence(seq) if seq is not None else None,
            'guard': not bool(mask & 1) if seq is not None else None,
            'guard_binary': False if mask == 1 else True if not mask & 1 else None}


def run():
    path = D.parent/'series335'/'forecasts335.json'
    check(digest(path) == json.loads((HERE/'seal335.json').read_bytes())['forecasts'])
    fixed = json.loads(path.read_bytes())
    totals = defaultdict(Counter)
    for name in old.c.ZIPS:
        records = json.loads(zlib.decompress((last.c.OLD/name).read_bytes()))
        for j, r in enumerate(records):
            clocks = defaultdict(lambda: deque(maxlen=48))
            bound = fixed[Path(name).stem][str(j)]
            for row, mask in zip(r['rows'], cap.unpack(bound['guard']), strict=True):
                seq = clocks[row[5]]
                seq.append(handler(row[1], row[3]) == OPEN)
                observe(totals, row[6], flags(mask, seq), row[5])

    results, matched = defaultdict(Counter), defaultdict(Counter)
    fac = old.factories(D.parent/'series335')['guard']
    for j, ((refs, pairs, _, views), raw) in enumerate(zip(
            metadata(last.ROOT), cap.a.ARCH.m.source(last.ROOT), strict=True)):
        expected = cap.unpack(fixed['r08b'][str(j)]['guard'])
        model = old.p.Split(fac)
        clocks = defaultdict(lambda: deque(maxlen=48))
        guessed = []
        for n, (event, sub, grant, reply, _) in enumerate(old.p.streams(raw, j, 'clean')):
            mask = model.issue(event, subtype=sub)
            check(mask == expected[n])
            lane = model.pending[0] if model.pending else None
            seq = None
            if lane is not None and not model.stop_all and lane not in model.failed:
                seq = clocks[lane]
                seq.append(event[1].kind == OPEN)
            guessed.append(flags(mask, seq))
            ok = model.finish(event[1].token, authorizations=grant, ordinary=reply)
            check(ok or model.stop_all or model.failed)
        check(len(guessed) == len(refs))
        for q, x, ref in zip(views['ordered'], guessed, refs, strict=True):
            observe(results, q, x, ref[2])
        for q, l, r, _ in pairs:
            check(views['ordered'][l] == 0 and views['ordered'][r] == q and
                  refs[l][8][:3] == refs[r][8][:3] and not refs[l][5] and not refs[r][5])
            window = all(refs[i][0] < refs[i][1] for i in (l, r))
            exact = expected[l] == 1 and expected[r] == 1 << q
            matched['phase/q'+str(q)].update(n=1, separated=int(exact), windows=int(window),
                                             with_window=int(window and exact))
            for k in ('open3', 'guard', 'guard_binary'):
                a, b = guessed[l][k], guessed[r][k]
                good = a is False and b is True
                matched[k+'/q'+str(q)].update(n=1, separated=int(good), reverse=int(a is True and b is False),
                                             absent=int(a is None or b is None), windows=int(window),
                                             with_window=int(window and good))
    check(sum(v['n'] for k, v in matched.items() if k.startswith('guard/')) == 524)
    return dict(older=totals, ordered=results, matched=matched)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = run()
    path = HERE/'prefix338.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(result, indent=2, sort_keys=True)+'\n')
    check(json.loads(path.read_bytes()) == result)
    print('verified', path.name)
