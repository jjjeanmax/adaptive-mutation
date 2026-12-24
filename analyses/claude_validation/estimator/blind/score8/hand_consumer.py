"""Hand-derived expected.json (block consumer) of the three examples of Codex message 59.

Never runs score8.py. Every per-window value below is written by hand from the README of the example; the
per-group counters are summed by the small aggregator here (independent of score8.py) and then compared with
the totals written by hand in TOTALS (both must agree before anything is written).
Run: python -I hand_consumer.py   (writes examples/m59_*/expected.json)
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
MS = 1_000_000
OUT = ('correct', 'wrong', 'ambiguous', 'expired', 'nothing')


def rc(after_ms, err=2000):
    """Receipt interval of the default receipt: after = cut + delay, error 2000 ns, lo >= cut holds."""
    return [after_ms * MS - err, after_ms * MS + err]


def st(holders, outcomes, stale=(False, False), od=False):
    return dict(holders=list(holders), outcomes=sorted(outcomes), stale=list(stale), order_differs=od)


def M(call, delivery, receipt, timely, late, after_end, cut, dl):
    return dict(call=call, delivery=delivery, receipt_ns=receipt, timely=list(timely), late=list(late),
                after_end=list(after_end), at_cut=cut, at_deadline=dl)


F2, T2 = (False, False), (True, True)


def W(session, task, k, q, tail, a, stop, back, deadline_ns, ordered, background=None):
    return dict(session=session, task=task, window=k, label=q, tail=tail, interval_ns=[a * MS, stop * MS],
                after_return=back, deadline_ns=deadline_ns,
                models=dict(ordered=ordered, background=background if background is not None else ordered))


# ------------------------------------------------------------------ m59_return_stale

def return_stale():
    A, B = ('sessb1000000', 'taska0000000'), ('sessb2000000', 'taskb0000000')
    win = []
    # task a: windows 1-2 normal (220, 420), windows 3-10 arrive at cut + 300 ms
    ok2 = lambda k, after, cut, dl: M(2, 'clock', rc(after), T2, F2, F2, cut, dl)  # noqa: E731
    win.append(W(*A, 1, 2, False, 100, 500, False, 450 * MS,
                 ok2(1, 220, st([], ['nothing']), st([2], ['correct']))))
    win.append(W(*A, 2, 2, False, 100, 500, False, 500 * MS - 1,
                 ok2(2, 420, st([1], ['correct']), st([2], ['correct']))))
    # window 3: own answer late (900 > 850); at the cut the q2 answer of window 2 (cut 400 <= 500) is in force
    # (600 < 850); at the deadline 850 it has just expired (850 >= 400 + 450)
    stale_cut = st([2], ['wrong'], T2)
    win.append(W(*A, 3, 0, False, 500, 2000, True, 850 * MS,
                 M(0, 'clock', rc(900), F2, T2, F2, stale_cut, st([2], ['expired'])),
                 M(2, 'clock', rc(900), F2, F2, F2, stale_cut, st([2], ['expired']))))
    # window 4: at the cut 800 window 2 still in force (800 < 850); at 1050 window 3 has just expired
    win.append(W(*A, 4, 0, False, 500, 2000, True, 1050 * MS,
                 M(0, 'clock', rc(1100), F2, T2, F2, stale_cut, st([3], ['expired']))))
    # window 5: at the cut 1000 window 3 (received 900) is in force; ordered 0 correct, background 2 wrong but
    # computed after the return (600 > 500): not stale
    win.append(W(*A, 5, 0, False, 500, 2000, True, 1250 * MS,
                 M(0, 'clock', rc(1300), F2, T2, F2, st([3], ['correct']), st([4], ['expired'])),
                 M(0, 'clock', rc(1300), F2, T2, F2, st([3], ['wrong']), st([4], ['expired']))))
    for k, held_cut, held_dl in ((6, 4, 5), (7, 5, 6)):
        win.append(W(*A, k, 0, False, 500, 2000, True, (k * 200 + 250) * MS,
                     M(0, 'clock', rc(k * 200 + 300), F2, T2, F2, st([held_cut], ['correct']),
                       st([held_dl], ['expired']))))
    win.append(W(*A, 8, 0, True, 500, 2000, True, 1850 * MS,
                 M(0, 'clock', rc(1900), F2, T2, F2, st([6], ['correct']), st([7], ['expired']))))
    # windows 9, 10: deadline = stop - 1 ns = 1999.999999 ms; window 8 (received 1900, expires 2050) in force
    win.append(W(*A, 9, 0, True, 500, 2000, True, 2000 * MS - 1,
                 M(0, 'clock', rc(2100), F2, T2, T2, st([7], ['correct']), st([8], ['correct']))))
    win.append(W(*A, 10, 0, True, 500, 2000, True, 2000 * MS - 1,
                 M(0, 'clock', rc(2300), F2, T2, T2, st([8], ['correct']), st([8], ['correct']))))
    # task b: normal delivery cut + 20 ms; closure at 700, partial window 4, tail 5-7
    win.append(W(*B, 1, 2, False, 100, 500, False, 450 * MS,
                 ok2(1, 220, st([], ['nothing']), st([2], ['correct']))))
    win.append(W(*B, 2, 2, False, 100, 500, False, 500 * MS - 1,
                 ok2(2, 420, st([1], ['correct']), st([2], ['correct']))))
    win.append(W(*B, 3, 0, False, 500, 1400, True, 850 * MS,
                 M(0, 'clock', rc(620), T2, F2, F2, stale_cut, st([4], ['correct'])),
                 M(2, 'clock', rc(620), T2, F2, F2, stale_cut, st([4], ['correct']))))
    win.append(W(*B, 4, 0, False, 500, 1400, True, 1050 * MS,
                 M(0, 'clock', rc(820), T2, F2, F2, st([3], ['correct']), st([5], ['correct'])),
                 M(0, 'clock', rc(820), T2, F2, F2, st([3], ['wrong']), st([5], ['correct']))))
    win.append(W(*B, 5, 0, True, 500, 1400, True, 1250 * MS,
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['correct']), st([6], ['correct']))))
    win.append(W(*B, 6, 0, True, 500, 1400, True, 1400 * MS - 1,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([5], ['correct']), st([6], ['correct']))))
    win.append(W(*B, 7, 0, True, 500, 1400, True, 1400 * MS - 1,
                 M(0, 'clock', rc(1420), F2, T2, T2, st([6], ['correct']), st([6], ['correct']))))
    return win


# ------------------------------------------------------------------ m59_after_end

def after_end():
    A = ('sessb1000000', 'taska0000000')
    win = []
    win.append(W(*A, 1, 1, False, 100, 300, False, 300 * MS - 1,
                 M(1, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([1], ['correct']))))
    # window 2, short q0 after q1, stop 450: receipt 460 after the end; the q1 answer of window 1 (cut 200 <= 300,
    # expires 650) is in force at the cut and still at the last instant of the interval
    s1 = st([1], ['wrong'], T2)
    win.append(W(*A, 2, 0, False, 300, 450, True, 450 * MS - 1,
                 M(0, 'clock', rc(460), F2, T2, T2, s1, s1),
                 M(1, 'clock', rc(460), F2, F2, T2, s1, s1)))
    # window 3, q2 450-700: receipt [694.999, 705.001] ms straddles the end 700; at 699.999999 window 2 (stale,
    # cut 400 <= 450) or window 3 (correct) may be held
    r3 = [694_999_000, 705_001_000]
    s2 = st([2], ['wrong'], T2)
    d3 = st([2, 3], ['correct', 'wrong'], (False, True))
    win.append(W(*A, 3, 2, False, 450, 700, False, 700 * MS - 1,
                 M(2, 'clock', r3, (False, True), (False, True), (False, True), s2, d3)))
    # window 4, q4 700-900: receipt 950 after the end; the q2 answer of window 3 (cut 600 <= 700, expires 1050)
    # is held at the cut and at 899.999999
    s3 = st([3], ['wrong'], T2)
    win.append(W(*A, 4, 4, False, 700, 900, False, 900 * MS - 1,
                 M(4, 'clock', rc(950), F2, T2, T2, s3, s3),
                 M(6, 'clock', rc(950), F2, F2, T2, s3, s3)))
    # window 5, return to q0 at 900 (closure, partial window): at the cut window 4 is held (cut 800 <= 900)
    win.append(W(*A, 5, 0, False, 900, 1600, True, 1250 * MS,
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['wrong'], T2), st([6], ['correct'])),
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['ambiguous']), st([6], ['correct']))))
    win.append(W(*A, 6, 0, True, 900, 1600, True, 1450 * MS,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([5], ['correct']), st([7], ['correct']))))
    win.append(W(*A, 7, 0, True, 900, 1600, True, 1600 * MS - 1,
                 M(0, 'clock', rc(1420), T2, F2, F2, st([6], ['correct']), st([7], ['correct']))))
    win.append(W(*A, 8, 0, True, 900, 1600, True, 1600 * MS - 1,
                 M(0, 'clock', rc(1620), F2, T2, T2, st([7], ['correct']), st([7], ['correct']))))
    return win


# ------------------------------------------------------------------ m59_missing_receipt

def missing_receipt():
    A = ('sessb1000000', 'taska0000000')
    win = []
    win.append(W(*A, 1, 2, False, 100, 500, False, 450 * MS,
                 M(2, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([1], ['correct'])),
                 M(2, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([2], ['correct']))))
    # window 2: ordered fingerprint mismatch (no clock record), background received 420
    win.append(W(*A, 2, 2, False, 100, 500, False, 500 * MS - 1,
                 M(2, 'receipt_mismatch', None, F2, F2, F2, st([1], ['correct']), st([1], ['correct'])),
                 M(2, 'clock', rc(420), T2, F2, F2, st([1], ['correct']), st([2], ['correct']))))
    # window 3: no receipt. ordered holds window 1 (expires 650), background window 2 (expires 850)
    win.append(W(*A, 3, 0, False, 500, 1800, True, 850 * MS,
                 M(0, 'no_receipt', None, F2, F2, F2, st([1], ['wrong'], T2), st([1], ['expired'])),
                 M(0, 'no_receipt', None, F2, F2, F2, st([2], ['wrong'], T2), st([2], ['expired']))))
    # window 4: duplicate receipts (integrity, both models)
    win.append(W(*A, 4, 0, False, 500, 1800, True, 1050 * MS,
                 M(0, 'receipt_integrity', None, F2, F2, F2, st([1], ['expired']), st([1], ['expired'])),
                 M(0, 'receipt_integrity', None, F2, F2, F2, st([2], ['wrong'], T2), st([2], ['expired']))))
    # window 5: received 1300 (late), after window 6 (1220)
    win.append(W(*A, 5, 0, False, 500, 1800, True, 1250 * MS,
                 M(0, 'clock', rc(1300), F2, T2, F2, st([1], ['expired']), st([6], ['correct'])),
                 M(0, 'clock', rc(1300), F2, T2, F2, st([2], ['expired']), st([6], ['correct']))))
    win.append(W(*A, 6, 0, False, 500, 1800, True, 1450 * MS,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([1], ['expired']), st([7], ['correct'])),
                 M(0, 'clock', rc(1220), T2, F2, F2, st([2], ['expired']), st([7], ['correct']))))
    # window 7: at 1400 windows 5 (1300) and 6 (1220) are received: highest index 6, latest receipt 5
    win.append(W(*A, 7, 0, True, 500, 1800, True, 1650 * MS,
                 M(0, 'clock', rc(1420), T2, F2, F2, st([6], ['correct'], od=True), st([8], ['correct']))))
    win.append(W(*A, 8, 0, True, 500, 1800, True, 1800 * MS - 1,
                 M(0, 'clock', rc(1620), T2, F2, F2, st([7], ['correct']), st([8], ['correct']))))
    win.append(W(*A, 9, 0, True, 500, 1800, True, 1800 * MS - 1,
                 M(0, 'clock', rc(1820), F2, T2, T2, st([8], ['correct']), st([8], ['correct']))))
    return win


# ------------------------------------------------------------------ aggregation and hand totals

def counter():
    inst = lambda: dict({o: [0, 0] for o in OUT}, stale=[0, 0], order_differs=0)  # noqa: E731
    return dict(n=0, timely_lower=0, timely_upper=0, late=[0, 0], after_end=[0, 0],
                undelivered=dict(no_receipt=0, receipt_mismatch=0, receipt_integrity=0),
                at_cut=inst(), at_deadline=inst())


def add(c, w, r):
    c['n'] += 1
    for i, f in enumerate(('timely_lower', 'timely_upper')):
        c[f] += int(r['call'] == w['label'] and r['timely'][i])
    for f in ('late', 'after_end'):
        c[f] = [x + int(y) for x, y in zip(c[f], r[f])]
    if r['delivery'] != 'clock':
        c['undelivered'][r['delivery']] += 1
    for where in ('at_cut', 'at_deadline'):
        s, o = r[where], c[where]
        for name in OUT:
            o[name] = [o[name][0] + int(s['outcomes'] == [name]), o[name][1] + int(name in s['outcomes'])]
        o['stale'] = [x + int(y) for x, y in zip(o['stale'], s['stale'])]
        o['order_differs'] += int(s['order_differs'])


def aggregate(windows):
    out = {m: dict(cells={}, tail={}, return_q0=dict(non_tail=counter(), tail=counter()))
           for m in ('ordered', 'background')}
    for w in windows:
        for m, r in w['models'].items():
            g = out[m]['tail' if w['tail'] else 'cells'].setdefault(str(w['label']), counter())
            add(g, w, r)
            if w['after_return']:
                add(out[m]['return_q0']['tail' if w['tail'] else 'non_tail'], w, r)
    return out


def T(n, lo, up, late=(0, 0), end=(0, 0), und=(0, 0, 0), cut=None, dl=None):
    """Hand total of one group; cut/dl: {outcome: [l, u], 'stale': [l, u], 'od': x}."""
    def inst(d):
        d = dict(d or {})
        od = d.pop('od', 0)
        base = dict({o: [0, 0] for o in OUT}, stale=[0, 0], order_differs=od)
        base.update({k: list(v) for k, v in d.items()})
        return base
    return dict(n=n, timely_lower=lo, timely_upper=up, late=list(late), after_end=list(end),
                undelivered=dict(no_receipt=und[0], receipt_mismatch=und[1], receipt_integrity=und[2]),
                at_cut=inst(cut), at_deadline=inst(dl))


def same(cells, tail):
    return dict(cells=cells, tail=tail, return_q0=dict(non_tail=cells['0'], tail=tail['0']))


# the totals derived by hand in the README files
q2_rs = T(4, 4, 4, cut=dict(correct=[2, 2], nothing=[2, 2]), dl=dict(correct=[4, 4]))
TOTALS = {
    'm59_return_stale': dict(
        ordered=same({'2': q2_rs,
                      '0': T(7, 2, 2, late=(5, 5), cut=dict(correct=[4, 4], wrong=[3, 3], stale=[3, 3]),
                             dl=dict(expired=[5, 5], correct=[2, 2]))},
                     {'0': T(6, 2, 2, late=(4, 4), end=(3, 3), cut=dict(correct=[6, 6]),
                             dl=dict(correct=[5, 5], expired=[1, 1]))}),
        background=same({'2': q2_rs,
                         '0': T(7, 1, 1, late=(4, 4), cut=dict(correct=[2, 2], wrong=[5, 5], stale=[3, 3]),
                                dl=dict(expired=[5, 5], correct=[2, 2]))},
                        {'0': T(6, 2, 2, late=(4, 4), end=(3, 3), cut=dict(correct=[6, 6]),
                                dl=dict(correct=[5, 5], expired=[1, 1]))})),
    'm59_after_end': dict(
        ordered=same({'1': T(1, 1, 1, cut=dict(nothing=[1, 1]), dl=dict(correct=[1, 1])),
                      '0': T(2, 1, 1, late=(1, 1), end=(1, 1), cut=dict(wrong=[2, 2], stale=[2, 2]),
                             dl=dict(wrong=[1, 1], correct=[1, 1], stale=[1, 1])),
                      '2': T(1, 0, 1, late=(0, 1), end=(0, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                             dl=dict(correct=[0, 1], wrong=[0, 1], stale=[0, 1])),
                      '4': T(1, 0, 0, late=(1, 1), end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                             dl=dict(wrong=[1, 1], stale=[1, 1]))},
                     {'0': T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]), dl=dict(correct=[3, 3]))}),
        background=same({'1': T(1, 1, 1, cut=dict(nothing=[1, 1]), dl=dict(correct=[1, 1])),
                         '0': T(2, 1, 1, end=(1, 1), cut=dict(wrong=[1, 1], ambiguous=[1, 1], stale=[1, 1]),
                                dl=dict(wrong=[1, 1], correct=[1, 1], stale=[1, 1])),
                         '2': T(1, 0, 1, late=(0, 1), end=(0, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                                dl=dict(correct=[0, 1], wrong=[0, 1], stale=[0, 1])),
                         '4': T(1, 0, 0, end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                                dl=dict(wrong=[1, 1], stale=[1, 1]))},
                        {'0': T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]),
                                dl=dict(correct=[3, 3]))})),
    'm59_missing_receipt': dict(
        ordered=same({'2': T(2, 1, 1, und=(0, 1, 0), cut=dict(nothing=[1, 1], correct=[1, 1]),
                             dl=dict(correct=[2, 2])),
                      '0': T(4, 1, 1, late=(1, 1), und=(1, 0, 1), cut=dict(wrong=[1, 1], expired=[3, 3], stale=[1, 1]),
                             dl=dict(expired=[2, 2], correct=[2, 2]))},
                     {'0': T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3], od=1),
                             dl=dict(correct=[3, 3]))}),
        background=same({'2': T(2, 2, 2, cut=dict(nothing=[1, 1], correct=[1, 1]), dl=dict(correct=[2, 2])),
                         '0': T(4, 1, 1, late=(1, 1), und=(1, 0, 1),
                                cut=dict(wrong=[2, 2], expired=[2, 2], stale=[2, 2]),
                                dl=dict(expired=[2, 2], correct=[2, 2]))},
                        {'0': T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3], od=1),
                                dl=dict(correct=[3, 3]))})),
}


def main():
    for case, windows in (('m59_return_stale', return_stale()), ('m59_after_end', after_end()),
                          ('m59_missing_receipt', missing_receipt())):
        agg = aggregate(windows)
        assert agg == TOTALS[case], case
        e = dict(consumer=dict(version='score8-consumer/1', expiry_ns=450 * MS, windows=windows,
                               conditions=dict(u1=agg)))
        (HERE / 'examples' / case / 'expected.json').write_text(json.dumps(e, ensure_ascii=False, indent=1) + '\n',
                                                                 encoding='utf-8', newline='\n')
        print('written', case, len(windows), 'windows')


if __name__ == '__main__':
    main()
