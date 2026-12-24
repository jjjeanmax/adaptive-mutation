"""Hand-derived expected.json (block consumer, Codex message 60) of the examples m59_*, m60_boundaries, m60_exact.

Never runs score8.py. Every per-window and per-boundary value below is written by hand from the README of the
example; the per-group counters are summed by the small aggregator here (independent of score8.py) and then
compared with the totals written by hand in TOTALS (both must agree before anything is written).
Rules (DEFINITION_CONSUMER.md, section 4): the answer of window j is in force from its receipt (inclusive) to
j*200 + 250 ms (exclusive); the held answer is that of the highest delivered window; deadline instant
D_k = min(cut + 250 ms, stop) - 1 ns.
Run: python -I hand_consumer.py   (writes examples/m59_*/expected.json and examples/m60_*/expected.json)
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
MS = 1_000_000
OUT = ('correct', 'wrong', 'ambiguous', 'expired', 'nothing')
F2, T2, FT = (False, False), (True, True), (False, True)


class Ns(int):
    """A time written to the nanosecond; every other time below is in milliseconds (m60_exact)."""


def ns(v):
    return int(v) if isinstance(v, Ns) else v * MS


def rc(after_ms, err=2000):
    """Receipt interval of the default receipt: after = cut + delay, error 2000 ns, lo >= cut holds."""
    return [after_ms * MS - err, after_ms * MS + err]


def dl(cut_ms, stop_ms):
    """Deadline instant D_k = min(cut + 250, stop) - 1 ns."""
    return min((cut_ms + 250) * MS, ns(stop_ms)) - 1


def st(holders, outcomes, stale=F2, unc=False):
    return dict(holders=list(holders), outcomes=sorted(outcomes), stale=list(stale), uncertain=unc)


def M(call, delivery, receipt, timely, late, after_end, cut, at_dl, newer=F2):
    return dict(call=call, delivery=delivery, receipt_ns=receipt, timely=list(timely), late=list(late),
                after_end=list(after_end), after_newer=list(newer), at_cut=cut, at_deadline=at_dl)


def W(session, task, k, q, tail, a, stop, back, ordered, background=None):
    return dict(session=session, task=task, window=k, label=q, tail=tail, interval_ns=[ns(a), ns(stop)],
                after_return=back, deadline_ns=dl(k * 200, stop),
                models=dict(ordered=ordered, background=background if background is not None else ordered))


def TR(session, task, t_ms, frm, to, closure, ordered, background=None):
    """ordered/background: (main status, late_receipt)."""
    b = background if background is not None else ordered
    return dict(session=session, task=task, t_change_ns=ns(t_ms), **{'from': frm}, to=to, closure=closure,
                models=dict(ordered=dict(status=ordered[0], late_receipt=ordered[1]),
                            background=dict(status=b[0], late_receipt=b[1])))


# ------------------------------------------------------------------ m59_return_stale

def return_stale():
    A, B = ('sessb1000000', 'taska0000000'), ('sessb2000000', 'taskb0000000')
    win = []
    ok2 = lambda after, cut, d: M(2, 'clock', rc(after), T2, F2, F2, cut, d)  # noqa: E731
    # task a: windows 1-2 normal (220, 420), windows 3-10 arrive at cut + 300 ms, i.e. after their own expiry
    win.append(W(*A, 1, 2, False, 100, 500, False, ok2(220, st([], ['nothing']), st([2], ['correct']))))
    win.append(W(*A, 2, 2, False, 100, 500, False, ok2(420, st([1], ['correct']), st([2], ['correct']))))
    # window 3: at the cut 600 the q2 answer of window 2 (cut 400 <= 500) is in force (600 < 650): stale error;
    # at 849.999999 it has expired, window 3 is not yet received (899.998)
    stale_cut = st([2], ['wrong'], T2)
    win.append(W(*A, 3, 0, False, 500, 2000, True,
                 M(0, 'clock', rc(900), F2, T2, F2, stale_cut, st([2], ['expired'])),
                 M(2, 'clock', rc(900), F2, F2, F2, stale_cut, st([2], ['expired']))))
    # window 4: at the cut 800 window 2 has expired (800 >= 650), window 3 not yet received (899.998 > 800)
    win.append(W(*A, 4, 0, False, 500, 2000, True,
                 M(0, 'clock', rc(1100), F2, T2, F2, st([2], ['expired']), st([3], ['expired']))))
    # windows 5-7: every answer is received 300 ms after its cut, 50 ms after its own expiry: always expired
    for k in (5, 6, 7):
        win.append(W(*A, k, 0, False, 500, 2000, True,
                     M(0, 'clock', rc(k * 200 + 300), F2, T2, F2, st([k - 2], ['expired']),
                       st([k - 1], ['expired']))))
    win.append(W(*A, 8, 0, True, 500, 2000, True,
                 M(0, 'clock', rc(1900), F2, T2, F2, st([6], ['expired']), st([7], ['expired']))))
    win.append(W(*A, 9, 0, True, 500, 2000, True,
                 M(0, 'clock', rc(2100), F2, T2, T2, st([7], ['expired']), st([8], ['expired']))))
    win.append(W(*A, 10, 0, True, 500, 2000, True,
                 M(0, 'clock', rc(2300), F2, T2, T2, st([8], ['expired']), st([8], ['expired']))))
    # task b: normal delivery cut + 20 ms; closure at 700, partial window 4, tail 5-7
    win.append(W(*B, 1, 2, False, 100, 500, False, ok2(220, st([], ['nothing']), st([2], ['correct']))))
    win.append(W(*B, 2, 2, False, 100, 500, False, ok2(420, st([1], ['correct']), st([2], ['correct']))))
    win.append(W(*B, 3, 0, False, 500, 1400, True,
                 M(0, 'clock', rc(620), T2, F2, F2, stale_cut, st([4], ['correct'])),
                 M(2, 'clock', rc(620), T2, F2, F2, stale_cut, st([4], ['correct']))))
    win.append(W(*B, 4, 0, False, 500, 1400, True,
                 M(0, 'clock', rc(820), T2, F2, F2, st([3], ['correct']), st([5], ['correct'])),
                 M(0, 'clock', rc(820), T2, F2, F2, st([3], ['wrong']), st([5], ['correct']))))
    win.append(W(*B, 5, 0, True, 500, 1400, True,
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['correct']), st([6], ['correct']))))
    win.append(W(*B, 6, 0, True, 500, 1400, True,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([5], ['correct']), st([6], ['correct']))))
    win.append(W(*B, 7, 0, True, 500, 1400, True,
                 M(0, 'clock', rc(1420), F2, T2, T2, st([6], ['correct']), st([6], ['correct']))))
    tr = [TR(*A, 100, 0, 2, False, ('within', False)), TR(*A, 500, 2, 0, False, ('late', False)),
          TR(*B, 100, 0, 2, False, ('within', False)),
          TR(*B, 500, 2, 0, False, ('within', False), ('late', False))]
    return win, tr


# ------------------------------------------------------------------ m59_after_end

def after_end():
    A = ('sessb1000000', 'taska0000000')
    win = []
    win.append(W(*A, 1, 1, False, 100, 300, False,
                 M(1, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([1], ['correct']))))
    # window 2, short q0 after q1, stop 450: receipt 460 after the end; the q1 answer of window 1 (cut 200 <= 300,
    # expires 450) is in force at the cut 400 and still at 449.999999
    s1 = st([1], ['wrong'], T2)
    win.append(W(*A, 2, 0, False, 300, 450, True,
                 M(0, 'clock', rc(460), F2, T2, T2, s1, s1),
                 M(1, 'clock', rc(460), F2, F2, T2, s1, s1)))
    # window 3, q2 450-700: receipt [694.999, 705.001] straddles the end 700; at 699.999999 window 2 (expired at
    # 650) or window 3 (correct) may be held
    r3 = [694_999_000, 705_001_000]
    d3 = st([2, 3], ['correct', 'expired'], F2, True)
    win.append(W(*A, 3, 2, False, 450, 700, False,
                 M(2, 'clock', r3, FT, FT, FT, st([2], ['wrong'], T2), d3)))
    # window 4, q4 700-900: receipt 950 after the end; window 3 (cut 600 <= 700) in force at the cut 800 (< 850),
    # expired at 899.999999
    s3 = st([3], ['wrong'], T2)
    win.append(W(*A, 4, 4, False, 700, 900, False,
                 M(4, 'clock', rc(950), F2, T2, T2, s3, st([3], ['expired'])),
                 M(6, 'clock', rc(950), F2, F2, T2, s3, st([3], ['expired']))))
    # window 5, return to q0 at 900 (closure, partial window): at the cut window 4 is in force (1000 < 1050)
    win.append(W(*A, 5, 0, False, 900, 1600, True,
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['wrong'], T2), st([6], ['correct'])),
                 M(0, 'clock', rc(1020), T2, F2, F2, st([4], ['ambiguous']), st([6], ['correct']))))
    win.append(W(*A, 6, 0, True, 900, 1600, True,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([5], ['correct']), st([7], ['correct']))))
    win.append(W(*A, 7, 0, True, 900, 1600, True,
                 M(0, 'clock', rc(1420), T2, F2, F2, st([6], ['correct']), st([7], ['correct']))))
    win.append(W(*A, 8, 0, True, 900, 1600, True,
                 M(0, 'clock', rc(1620), F2, T2, T2, st([7], ['correct']), st([7], ['correct']))))
    tr = [TR(*A, 100, 0, 1, False, ('within', False)),
          TR(*A, 300, 1, 0, False, ('no_match', True), ('no_match', False)),
          TR(*A, 450, 0, 2, False, ('uncertain', False)),
          TR(*A, 700, 2, 4, False, ('no_match', True), ('no_match', False)),
          TR(*A, 900, 4, 0, True, ('within', False))]
    return win, tr


# ------------------------------------------------------------------ m59_missing_receipt

def missing_receipt():
    A = ('sessb1000000', 'taska0000000')
    win = []
    win.append(W(*A, 1, 2, False, 100, 500, False,
                 M(2, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([1], ['correct'])),
                 M(2, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([2], ['correct']))))
    # window 2: ordered fingerprint mismatch (no clock record): at 499.999999 window 1 has expired (450)
    win.append(W(*A, 2, 2, False, 100, 500, False,
                 M(2, 'receipt_mismatch', None, F2, F2, F2, st([1], ['correct']), st([1], ['expired'])),
                 M(2, 'clock', rc(420), T2, F2, F2, st([1], ['correct']), st([2], ['correct']))))
    # window 3: no receipt. ordered holds window 1 (expired at 450), background window 2 (in force to 650)
    win.append(W(*A, 3, 0, False, 500, 1800, True,
                 M(0, 'no_receipt', None, F2, F2, F2, st([1], ['expired']), st([1], ['expired'])),
                 M(0, 'no_receipt', None, F2, F2, F2, st([2], ['wrong'], T2), st([2], ['expired']))))
    # window 4: duplicate receipts (integrity, both models)
    win.append(W(*A, 4, 0, False, 500, 1800, True,
                 M(0, 'receipt_integrity', None, F2, F2, F2, st([1], ['expired']), st([1], ['expired'])),
                 M(0, 'receipt_integrity', None, F2, F2, F2, st([2], ['expired']), st([2], ['expired']))))
    # window 5: received 1300 (late), after window 6 (1220): reverse order, surely
    win.append(W(*A, 5, 0, False, 500, 1800, True,
                 M(0, 'clock', rc(1300), F2, T2, F2, st([1], ['expired']), st([6], ['correct']), T2),
                 M(0, 'clock', rc(1300), F2, T2, F2, st([2], ['expired']), st([6], ['correct']), T2)))
    win.append(W(*A, 6, 0, False, 500, 1800, True,
                 M(0, 'clock', rc(1220), T2, F2, F2, st([1], ['expired']), st([7], ['correct'])),
                 M(0, 'clock', rc(1220), T2, F2, F2, st([2], ['expired']), st([7], ['correct']))))
    # window 7: at 1400 windows 5 (1300) and 6 (1220) are received: highest index 6 holds, no uncertainty
    win.append(W(*A, 7, 0, True, 500, 1800, True,
                 M(0, 'clock', rc(1420), T2, F2, F2, st([6], ['correct']), st([8], ['correct']))))
    win.append(W(*A, 8, 0, True, 500, 1800, True,
                 M(0, 'clock', rc(1620), T2, F2, F2, st([7], ['correct']), st([8], ['correct']))))
    win.append(W(*A, 9, 0, True, 500, 1800, True,
                 M(0, 'clock', rc(1820), F2, T2, T2, st([8], ['correct']), st([8], ['correct']))))
    tr = [TR(*A, 100, 0, 2, False, ('within', False)), TR(*A, 500, 2, 0, False, ('late', False))]
    return win, tr


# ------------------------------------------------------------------ m60_boundaries

def boundaries():
    A = ('sessb1000000', 'taska0000000')
    win = []
    # window 1: receipt [349.996, 350.000], hi = change at 100 + 250 exactly
    win.append(W(*A, 1, 2, False, 100, 500, False,
                 M(2, 'clock', [349_996_000, 350_000_000], T2, F2, F2, st([], ['nothing']), st([1], ['correct']))))
    # window 2: receipt [499.996, 500.000], hi = end of the phase exactly
    win.append(W(*A, 2, 2, False, 100, 500, False,
                 M(2, 'clock', [499_996_000, 500_000_000], FT, FT, FT, st([1], ['correct']),
                   st([1, 2], ['correct', 'expired'], F2, True))))
    # window 3: receipt [700.000, 700.004], lo = end of the phase exactly: already after the end
    c3 = st([2], ['wrong'], T2)
    win.append(W(*A, 3, 3, False, 500, 700, False,
                 M(3, 'clock', [700_000_000, 700_004_000], F2, T2, T2, c3, st([2], ['expired'])),
                 M(6, 'clock', [700_000_000, 700_004_000], F2, F2, T2, c3, st([2], ['expired']))))
    # window 4: receipt [1049.996, 1050.000], hi = expiry exactly; timely in the main scoring (inclusive)
    d4 = st([3, 4], ['correct', 'expired'], F2, True)
    win.append(W(*A, 4, 1, False, 700, 1900, False,
                 M(1, 'clock', [1_049_996_000, 1_050_000_000], T2, F2, F2, st([3], ['wrong'], T2), d4),
                 M(1, 'clock', [1_049_996_000, 1_050_000_000], T2, F2, F2, st([3], ['ambiguous']), d4)))
    # window 5: receipt [1250.000, 1250.004], lo = expiry exactly: never in force at the consumer. It also arrives
    # after window 6 (1220): at 1249.999999 window 6 holds (correct). Corrected after the first run (see README)
    win.append(W(*A, 5, 1, False, 700, 1900, False,
                 M(1, 'clock', [1_250_000_000, 1_250_004_000], FT, FT, F2, st([3], ['expired']),
                   st([6], ['correct']), T2)))
    win.append(W(*A, 6, 1, False, 700, 1900, False,
                 M(1, 'clock', rc(1220), T2, F2, F2, st([4], ['expired']), st([7], ['correct']))))
    win.append(W(*A, 7, 1, False, 700, 1900, False,
                 M(1, 'clock', rc(1420), T2, F2, F2, st([6], ['correct']), st([7], ['correct']))))
    # window 8 received 1840, after window 9 (1830, six-phase set): at 1849.999999 window 9 holds (ambiguous); the
    # older packet 8 never becomes the holder. Answer 8 was never in force: at 1830 window 8 was not yet received and
    # window 7 had expired (1650). Reverse order, not the cancellation of an active answer (that is m60_exact, D)
    win.append(W(*A, 8, 1, False, 700, 1900, False,
                 M(1, 'clock', rc(1840), T2, F2, F2, st([7], ['correct']), st([9], ['ambiguous']), T2)))
    win.append(W(*A, 9, 1, False, 700, 1900, False,
                 M(6, 'clock', rc(1830), T2, F2, F2, st([7], ['expired']), st([9], ['ambiguous']))))
    win.append(W(*A, 10, 0, False, 1900, 2600, True,
                 M(0, 'clock', rc(2020), T2, F2, F2, st([9], ['ambiguous']), st([11], ['correct']))))
    win.append(W(*A, 11, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2220), T2, F2, F2, st([10], ['correct']), st([12], ['correct']))))
    win.append(W(*A, 12, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2420), T2, F2, F2, st([11], ['correct']), st([12], ['correct']))))
    win.append(W(*A, 13, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2620), F2, T2, T2, st([12], ['correct']), st([12], ['correct']))))
    tr = [TR(*A, 100, 0, 2, False, ('within', False)),
          TR(*A, 500, 2, 3, False, ('no_match', True), ('no_match', False)),
          TR(*A, 700, 3, 1, False, ('late', False)),
          TR(*A, 1900, 1, 0, True, ('within', False))]
    return win, tr


# ------------------------------------------------------------------ m60_exact

def exact():
    """Evaluation moments exactly on a boundary of the consumer rules (V3 review). Both models answer the same."""
    A = ('sessb1000000', 'taska0000000')
    E = Ns(1_050_000_001)  # end of q1 = start of q4: 1050 ms + 1 ns
    win = []
    win.append(W(*A, 1, 2, False, 100, 500, False,
                 M(2, 'clock', rc(220), T2, F2, F2, st([], ['nothing']), st([2], ['correct']))))
    win.append(W(*A, 2, 2, False, 100, 500, False,
                 M(2, 'clock', rc(420), T2, F2, F2, st([1], ['correct']), st([2], ['correct']))))
    # E: q3 [500, 600) ends on the cut 600 of window 3 (left label q3); answer 3 received at 620, after the end.
    # At 600 and at 599.999999 window 2 (q2, cut 400 <= 500) is held and in force (to 650): stale error
    win.append(W(*A, 3, 3, False, 500, 600, False,
                 M(3, 'clock', rc(620), F2, T2, T2, st([2], ['wrong'], T2), st([2], ['wrong'], T2))))
    # window 4: at the cut 800 window 3 (q3, cut 600 <= start 600) is in force (to 850): stale error;
    # D_4 = min(1050, 1050.000001) - 1 ns = 1049.999999: own answer in force (to 1050)
    win.append(W(*A, 4, 1, False, 600, E, False,
                 M(1, 'clock', rc(820), T2, F2, F2, st([3], ['wrong'], T2), st([4], ['correct']))))
    # A: D_5 = min(1250, 1050.000001) - 1 ns = 1050.000000 = expiry of window 4 exactly: expired (exclusive).
    # Window 5 received [1059.998, 1060.002], after the end of q1: not timely, late, after the end
    win.append(W(*A, 5, 1, False, 600, E, False,
                 M(1, 'clock', rc(1060), F2, T2, T2, st([4], ['correct']), st([4], ['expired']))))
    # window 6: at the cut 1200 window 5 (q1, cut 1000 <= 1050.000001) in force (to 1250): stale error
    win.append(W(*A, 6, 4, False, E, 1900, False,
                 M(4, 'clock', [1_399_996_000, 1_400_000_000], T2, F2, F2, st([5], ['wrong'], T2),
                   st([6], ['correct']))))
    # C: at the cut 1400 of window 7, hi_6 = 1400 exactly: window 6 surely received, the only holder (in force to
    # 1450); at 1649.999999 window 8 (1620) is the highest delivered
    win.append(W(*A, 7, 4, False, E, 1900, False,
                 M(4, 'clock', [1_600_000_000, 1_600_004_000], T2, F2, F2, st([6], ['correct']),
                   st([8], ['correct']))))
    # B: at the cut 1600 of window 8, lo_7 = 1600 exactly: window 7 possibly received (in force to 1650), else
    # window 6 (expired at 1450): uncertain. D: window 8 received at 1620, in force to 1850; the six-phase answer of
    # window 9 arrives at 1820 (normal order) and replaces it: at 1849.999999 ambiguous
    win.append(W(*A, 8, 4, False, E, 1900, False,
                 M(4, 'clock', rc(1620), T2, F2, F2, st([6, 7], ['correct', 'expired'], F2, True),
                   st([9], ['ambiguous']))))
    win.append(W(*A, 9, 4, False, E, 1900, False,
                 M(6, 'clock', rc(1820), T2, F2, F2, st([8], ['correct']), st([9], ['ambiguous']))))
    win.append(W(*A, 10, 0, False, 1900, 2600, True,
                 M(0, 'clock', rc(2020), T2, F2, F2, st([9], ['ambiguous']), st([11], ['correct']))))
    win.append(W(*A, 11, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2220), T2, F2, F2, st([10], ['correct']), st([12], ['correct']))))
    win.append(W(*A, 12, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2420), T2, F2, F2, st([11], ['correct']), st([12], ['correct']))))
    win.append(W(*A, 13, 0, True, 1900, 2600, True,
                 M(0, 'clock', rc(2620), F2, T2, T2, st([12], ['correct']), st([12], ['correct']))))
    tr = [TR(*A, 100, 0, 2, False, ('within', False)),
          TR(*A, 500, 2, 3, False, ('no_match', False)),  # E: no cut strictly inside [500, 600), no flag
          TR(*A, 600, 3, 1, False, ('within', False)),
          TR(*A, E, 1, 4, False, ('late', False)),
          TR(*A, 1900, 4, 0, True, ('within', False))]
    return win, tr


# ------------------------------------------------------------------ aggregation and hand totals

def counter():
    inst = lambda: dict({o: [0, 0] for o in OUT}, stale=[0, 0], uncertain=0)  # noqa: E731
    return dict(n=0, timely_lower=0, timely_upper=0, late=[0, 0], after_end=[0, 0], after_newer=[0, 0],
                undelivered=dict(no_receipt=0, receipt_mismatch=0, receipt_integrity=0),
                at_cut=inst(), at_deadline=inst())


def add(c, w, r):
    c['n'] += 1
    for i, f in enumerate(('timely_lower', 'timely_upper')):
        c[f] += int(r['call'] == w['label'] and r['timely'][i])
    for f in ('late', 'after_end', 'after_newer'):
        c[f] = [x + int(y) for x, y in zip(c[f], r[f])]
    if r['delivery'] != 'clock':
        c['undelivered'][r['delivery']] += 1
    for where in ('at_cut', 'at_deadline'):
        s, o = r[where], c[where]
        for name in OUT:
            o[name] = [o[name][0] + int(s['outcomes'] == [name]), o[name][1] + int(name in s['outcomes'])]
        o['stale'] = [x + int(y) for x, y in zip(o['stale'], s['stale'])]
        o['uncertain'] += int(s['uncertain'])


def aggregate(windows, transitions):
    out = {m: dict(cells={}, tail={}, return_q0=dict(non_tail=counter(), tail=counter()), transitions={},
                   closure=dict(changes=0, no_match=0, late_receipt=0))
           for m in ('ordered', 'background')}
    for w in windows:
        for m, r in w['models'].items():
            g = out[m]['tail' if w['tail'] else 'cells'].setdefault(str(w['label']), counter())
            add(g, w, r)
            if w['after_return']:
                add(out[m]['return_q0']['tail' if w['tail'] else 'non_tail'], w, r)
    for t in transitions:
        for m, r in t['models'].items():
            g = out[m]['closure'] if t['closure'] else out[m]['transitions'].setdefault(
                str(t['to']), dict(changes=0, no_match=0, late_receipt=0))
            g['changes'] += 1
            g['no_match'] += int(r['status'] == 'no_match')
            g['late_receipt'] += int(r['late_receipt'])
    return out


def T(n, lo, up, late=(0, 0), end=(0, 0), newer=(0, 0), und=(0, 0, 0), cut=None, dl=None):
    """Hand total of one group; cut/dl: {outcome: [l, u], 'stale': [l, u], 'unc': x}."""
    def inst(d):
        d = dict(d or {})
        unc = d.pop('unc', 0)
        base = dict({o: [0, 0] for o in OUT}, stale=[0, 0], uncertain=unc)
        base.update({k: list(v) for k, v in d.items()})
        return base
    return dict(n=n, timely_lower=lo, timely_upper=up, late=list(late), after_end=list(end), after_newer=list(newer),
                undelivered=dict(no_receipt=und[0], receipt_mismatch=und[1], receipt_integrity=und[2]),
                at_cut=inst(cut), at_deadline=inst(dl))


def C(changes, no_match=0, late=0):
    return dict(changes=changes, no_match=no_match, late_receipt=late)


def same(cells, tail, transitions, closure=C(0)):
    return dict(cells=cells, tail=tail, return_q0=dict(non_tail=cells['0'], tail=tail['0']),
                transitions=transitions, closure=closure)


# the totals derived by hand in the README files
q2_rs = T(4, 4, 4, cut=dict(correct=[2, 2], nothing=[2, 2]), dl=dict(correct=[4, 4]))
tail_rs = T(6, 2, 2, late=(4, 4), end=(3, 3), cut=dict(expired=[3, 3], correct=[3, 3]),
            dl=dict(expired=[3, 3], correct=[3, 3]))
tail_ae = T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]), dl=dict(correct=[3, 3]))
tail_mr = T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]), dl=dict(correct=[3, 3]))
tr_rs = {'2': C(2), '0': C(2)}
q2_bd = T(2, 1, 2, late=(0, 1), end=(0, 1), cut=dict(nothing=[1, 1], correct=[1, 1]),
          dl=dict(correct=[1, 2], expired=[0, 1], unc=1))
q0_bd = T(1, 1, 1, cut=dict(ambiguous=[1, 1]), dl=dict(correct=[1, 1]))
tail_bd = T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]), dl=dict(correct=[3, 3]))
q1_dl_bd = dict(correct=[3, 4], expired=[0, 1], ambiguous=[2, 2], unc=1)
ex = same({'2': T(2, 2, 2, cut=dict(nothing=[1, 1], correct=[1, 1]), dl=dict(correct=[2, 2])),
           '3': T(1, 0, 0, late=(1, 1), end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                  dl=dict(wrong=[1, 1], stale=[1, 1])),
           '1': T(2, 1, 1, late=(1, 1), end=(1, 1), cut=dict(wrong=[1, 1], correct=[1, 1], stale=[1, 1]),
                  dl=dict(correct=[1, 1], expired=[1, 1])),
           '4': T(4, 3, 3, cut=dict(wrong=[1, 1], correct=[2, 3], expired=[0, 1], stale=[1, 1], unc=1),
                  dl=dict(correct=[2, 2], ambiguous=[2, 2])),
           '0': T(1, 1, 1, cut=dict(ambiguous=[1, 1]), dl=dict(correct=[1, 1]))},
          {'0': T(3, 2, 2, late=(1, 1), end=(1, 1), cut=dict(correct=[3, 3]), dl=dict(correct=[3, 3]))},
          {'2': C(1), '3': C(1, 1, 0), '1': C(1), '4': C(1)}, C(1))
TOTALS = {
    'm59_return_stale': dict(
        ordered=same({'2': q2_rs,
                      '0': T(7, 2, 2, late=(5, 5), cut=dict(wrong=[2, 2], expired=[4, 4], correct=[1, 1], stale=[2, 2]),
                             dl=dict(expired=[5, 5], correct=[2, 2]))}, {'0': tail_rs}, tr_rs),
        background=same({'2': q2_rs,
                         '0': T(7, 1, 1, late=(4, 4), cut=dict(wrong=[3, 3], expired=[4, 4], stale=[2, 2]),
                                dl=dict(expired=[5, 5], correct=[2, 2]))}, {'0': tail_rs}, tr_rs)),
    'm59_after_end': dict(
        ordered=same({'1': T(1, 1, 1, cut=dict(nothing=[1, 1]), dl=dict(correct=[1, 1])),
                      '0': T(2, 1, 1, late=(1, 1), end=(1, 1), cut=dict(wrong=[2, 2], stale=[2, 2]),
                             dl=dict(wrong=[1, 1], correct=[1, 1], stale=[1, 1])),
                      '2': T(1, 0, 1, late=(0, 1), end=(0, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                             dl=dict(correct=[0, 1], expired=[0, 1], unc=1)),
                      '4': T(1, 0, 0, late=(1, 1), end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                             dl=dict(expired=[1, 1]))},
                     {'0': tail_ae}, {'1': C(1), '0': C(1, 1, 1), '2': C(1), '4': C(1, 1, 1)}, C(1)),
        background=same({'1': T(1, 1, 1, cut=dict(nothing=[1, 1]), dl=dict(correct=[1, 1])),
                         '0': T(2, 1, 1, end=(1, 1), cut=dict(wrong=[1, 1], ambiguous=[1, 1], stale=[1, 1]),
                                dl=dict(wrong=[1, 1], correct=[1, 1], stale=[1, 1])),
                         '2': T(1, 0, 1, late=(0, 1), end=(0, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                                dl=dict(correct=[0, 1], expired=[0, 1], unc=1)),
                         '4': T(1, 0, 0, end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                                dl=dict(expired=[1, 1]))},
                        {'0': tail_ae}, {'1': C(1), '0': C(1, 1, 0), '2': C(1), '4': C(1, 1, 0)}, C(1))),
    'm59_missing_receipt': dict(
        ordered=same({'2': T(2, 1, 1, und=(0, 1, 0), cut=dict(nothing=[1, 1], correct=[1, 1]),
                             dl=dict(correct=[1, 1], expired=[1, 1])),
                      '0': T(4, 1, 1, late=(1, 1), newer=(1, 1), und=(1, 0, 1), cut=dict(expired=[4, 4]),
                             dl=dict(expired=[2, 2], correct=[2, 2]))},
                     {'0': tail_mr}, {'2': C(1), '0': C(1)}),
        background=same({'2': T(2, 2, 2, cut=dict(nothing=[1, 1], correct=[1, 1]), dl=dict(correct=[2, 2])),
                         '0': T(4, 1, 1, late=(1, 1), newer=(1, 1), und=(1, 0, 1),
                                cut=dict(wrong=[1, 1], expired=[3, 3], stale=[1, 1]),
                                dl=dict(expired=[2, 2], correct=[2, 2]))},
                        {'0': tail_mr}, {'2': C(1), '0': C(1)})),
    'm60_boundaries': dict(
        ordered=same({'2': q2_bd,
                      '3': T(1, 0, 0, late=(1, 1), end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]),
                             dl=dict(expired=[1, 1])),
                      '1': T(6, 4, 5, late=(0, 1), newer=(2, 2),
                             cut=dict(wrong=[1, 1], expired=[3, 3], correct=[2, 2], stale=[1, 1]), dl=q1_dl_bd),
                      '0': q0_bd},
                     {'0': tail_bd}, {'2': C(1), '3': C(1, 1, 1), '1': C(1)}, C(1)),
        background=same({'2': q2_bd,
                         '3': T(1, 0, 0, end=(1, 1), cut=dict(wrong=[1, 1], stale=[1, 1]), dl=dict(expired=[1, 1])),
                         '1': T(6, 4, 5, late=(0, 1), newer=(2, 2),
                                cut=dict(ambiguous=[1, 1], expired=[3, 3], correct=[2, 2]), dl=q1_dl_bd),
                         '0': q0_bd},
                        {'0': tail_bd}, {'2': C(1), '3': C(1, 1, 0), '1': C(1)}, C(1))),
    'm60_exact': dict(
        ordered=ex, background=ex),
}


def main():
    for case, (windows, transitions) in (('m59_return_stale', return_stale()), ('m59_after_end', after_end()),
                                         ('m59_missing_receipt', missing_receipt()),
                                         ('m60_boundaries', boundaries()), ('m60_exact', exact())):
        agg = aggregate(windows, transitions)
        assert agg == TOTALS[case], case
        e = dict(consumer=dict(version='score8-consumer/2', expiry_ns=250 * MS, windows=windows,
                               transitions=transitions, conditions=dict(u1=agg)))
        (HERE / 'examples' / case / 'expected.json').write_text(json.dumps(e, ensure_ascii=False, indent=1) + '\n',
                                                                 encoding='utf-8', newline='\n')
        print('written', case, len(windows), 'windows', len(transitions), 'boundaries')


if __name__ == '__main__':
    main()
