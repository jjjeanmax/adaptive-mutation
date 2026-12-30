"""One replay per review lag. No input from the evaluated verdicts."""
import sys
import json
from hashlib import sha256, file_digest
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from struct import Struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stage338 import old, folder, restore, pairs, check, update
from capture291 import DAY, DELAYS, LAB, Context, Signal, encode, DelayedLogit, save
from phase_case_precursor import PathHistory, augment, PastBins

NAMES = ('activity', 'bag', 'order', 'loss', 'cal_activity', 'cal_order')
LOCK = HERE / 'sealed338.json'
CACHE = '0331f54106419b1d0ac7016a50e10fb81d6c6371ad480e5abe5d518997024e54'
ROW = Struct('<qq6d')


def code():
    files = [HERE / name for name in (
        'PLAN338.md', 'stage338.py', 'capture338.py', 'score338.py',
        'score291.py', 'score291.json', 'score217b.py', 'sealed291.json',
        'capture291.py', 'capture217b.py', 'sealed208.json', 'outside_outcomes/soc65/guide.py')]
    files.extend(LAB / name for name in ('phase_case_precursor.py', 'phase_case_activity.py',
                                         'phase_case_resolution.py', 'phase_case_context.py'))
    return {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for p in files}


def path(d):
    check(d in DELAYS, 'lag')
    return folder() / f'answers338_{d}.bin'


def run(d):
    pins = code()
    (prior, ends, data), digest = restore(folder())
    check(digest == CACHE, 'cache')
    pairs(data)
    expected = json.loads(old.LOCK.read_bytes())
    # No grade for any test case. Review times are consulted only here.
    queue = sorted((v[0], k) for part in (prior, data) for k, v in part.items())
    ctx, history, loss = Context(), PathHistory(), PathHistory()
    saved = {}
    control = old.Tracker()
    bag, order = DelayedLogit(), DelayedLogit()
    cal_a, cal_o = PastBins(), PastBins()
    seen, answer = sha256(), sha256()
    pos = tested = observed = two = changed = dropped = 0
    lag = d * DAY
    with path(d).open('xb') as f:
        for tick, (at, group) in enumerate(groupby(queue, key=itemgetter(0)), start=1):
            while pos < len(ends) and ends[pos][0] + lag < at:
                t = ends[pos][0]
                batch, b, o = [], [], []
                while pos < len(ends) and ends[pos][0] == t:
                    _, k, y = ends[pos]
                    first, e, snap, trace, a0, o0 = saved.pop(k)
                    rows = encode(e, snap)
                    batch.append((first, e, rows, y))
                    b.append((first, augment(e, rows[1], trace, ordered=False), y))
                    o.append((first, augment(e, rows[1], trace, ordered=True), y))
                    cal_a.receive(t + lag, first, a0, y)
                    cal_o.receive(t + lag, first, o0, y)
                    pos += 1
                control.teach(t + lag, batch)
                bag.update(t + lag, b)
                order.update(t + lag, o)
            keys = [k for _, k in group]
            events = tuple(Signal(k[0], *(prior[k] if k in prior else data[k])[2:]) for k in keys)
            snaps = ctx.batch(at, events)
            traces = history.batch(at, events)
            retained = tick % 5 != 0
            failures = loss.batch(at, events, retain=retained)
            if not retained:
                dropped += len(events)
            for k, e, snap, trace, reduced in zip(keys, events, snaps, traces, failures, strict=True):
                update(seen, (at, k, e, snap))
                rows = encode(e, snap)
                full = rows[1]
                raw_o = order.predict(at, augment(e, full, trace, ordered=True))
                if k in prior:
                    a0 = control.models[1].predict(at, full)
                    saved[k] = (at, e, snap, trace, a0, raw_o)
                    continue
                control.estimate(at, k, e, rows)
                raw_a = control.forecast.pop(k)[2]
                raw_b = bag.predict(at, augment(e, full, trace, ordered=False))
                raw_l = raw_o if trace == reduced else order.predict(
                    at, augment(e, full, reduced, ordered=True))
                record = ROW.pack(*k, raw_a, raw_b, raw_o, raw_l,
                                  cal_a.predict(at, raw_a), cal_o.predict(at, raw_o))
                f.write(record)
                answer.update(record)
                tested += 1
                observed += bool(trace)
                two += any(len(seq) == 2 for _, seq in trace)
                changed += trace != reduced
                if tested % 150000 == 0:
                    print('lag', d, 'cases', tested, flush=True)

    check(seen.hexdigest() == expected['stream'], 'observations differ from 291')
    check(control.commit.hexdigest() == expected['answers'][str(d)], 'control forecasts')
    check(tested == len(data) == expected['cases'] and
          pos == control.count == expected['receipts'][str(d)], 'coverage')
    check(pins == code(), 'changes while running')
    result = dict(cache=CACHE, code=pins, answers=answer.hexdigest(), control=control.commit.hexdigest(),
                  cases=tested, receipts=pos, with_history=observed, with_two=two,
                  changed_trace=changed, dropped=dropped, ticks=tick)
    save(path(d).with_suffix('.json'), result, True)


def seal():
    pins = code()
    rows = {}
    for d in DELAYS:
        item = json.loads(path(d).with_suffix('.json').read_bytes())
        check(item.pop('code') == pins and item.pop('cache') == CACHE, 'version mismatch')
        with path(d).open('rb') as f:
            check(file_digest(f, 'sha256').hexdigest() == item['answers'], 'changed answers')
        rows[str(d)] = item
    return dict(models=list(NAMES), code=pins, cache=CACHE, lag=rows)


def verify():
    receipt = json.loads(LOCK.read_bytes())
    check(receipt == seal(), 'invalid seal')
    return receipt


def forecasts(d):
    raw = path(d).read_bytes()
    item = json.loads(LOCK.read_bytes())['lag'][str(d)]
    check(sha256(raw).hexdigest() == item['answers'], 'changed answers')
    out = {r[:2]: r[2:] for r in ROW.iter_unpack(raw)}
    check(len(raw) == len(out)*ROW.size == item['cases']*ROW.size, 'duplicate or missing answer')
    return out


if __name__ == '__main__':
    check(sys.argv[1:] in (['1'], ['7'], ['--seal'], ['--verify']), '1 | 7 | --seal | --verify')
    if sys.argv[1].startswith('--'):
        save(LOCK, seal(), sys.argv[1] == '--seal')
    else:
        run(int(sys.argv[1]))
