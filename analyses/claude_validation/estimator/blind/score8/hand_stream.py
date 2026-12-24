"""Write examples/s63_*/expected_stream.json from the hand derivation of examples/S63_README.md.

Every number here is typed from that text; score8.py is not imported or run. Synthetic.
Run: python -I -B hand_stream.py
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
MS = 1_000_000
A = ('sessb1000000', 'taska0000000')
B = ('sessb2000000', 'taskb0000000')
MODELS = ('ordered', 'background')  # order of score8.MODELS (list of violation cells)
OK = dict(ready_line_ok=True, eof_before_last_window=False, partial_reply_line=False, invalid_reply_line=False,
          reply_timeout=False, input_refused=False, consumer_closed_first=False, killed_at_stop=False, returncode=0,
          stderr_bytes=0, trailing_stdout_bytes=0)
KILL = dict(OK, returncode=1, eof_before_last_window=True)
STUB = dict(OK, returncode=3, partial_reply_line=True)
CLOSE = dict(OK, consumer_closed_first=True)
NOLOG = dict.fromkeys(OK)


def cell(n, lower, upper, status, conclusion, open_=(), lost=0, unknown=0):
    return dict(n=n, timely_lower=lower, timely_upper=upper, excluded=0, status=status, conclusion=conclusion,
                open=list(open_), stream_lost=lost, stream_unknown=unknown)


def avail(kind=None, windows=0, exits=0, killed=0):
    a = dict(failures=int(kind == 'estimator'), estimator=dict(blocks=0, windows=0), channel=dict(blocks=0, windows=0),
             unknown=dict(blocks=0, windows=0), exit_after_complete=dict(blocks=exits, killed_at_stop=killed))
    if kind:
        a[kind] = dict(blocks=1, windows=windows)
    return {'u1': {m: a for m in MODELS}}


def violation(scope, block, interruption, first, lost, tail, classes, kind, cells, transitions,
              status='break_confirmed', unconfirmed=()):
    out = []
    for m in MODELS:
        for q, c in cells:
            out.append(dict({k: c[k] for k in ('n', 'timely_lower', 'timely_upper', 'excluded', 'status',
                                                'conclusion', 'open')}, model=m,
                            lost=c['stream_lost'] + c['stream_unknown'], **{'class': q}))
    return dict(session=scope[0], task=scope[1], block=block, condition='u1', interruption=interruption,
                status=status, first_missing=first, lost_windows=lost, unconfirmed_windows=list(unconfirmed),
                tail_windows=tail, non_tail_labelled=classes, kind=kind, cells=out, transitions=transitions)


def case(name, b1, b2, statuses, cells, without, violations, availability):
    """b1, b2: (signals, interruption); signals NOLOG = block without log; statuses: [(status, first_missing)] for
    a, b; cells: {class: cell}; without: {class: (conclusion, open)} of the run without stream.json."""
    stream = dict(
        version='score8-stream/1',
        blocks=[dict(block='b1', condition='u1', log_present=b1[0] is not NOLOG, signals=b1[0], interruption=b1[1]),
                dict(block='b2', condition='u1', log_present=b2[0] is not NOLOG, signals=b2[0], interruption=b2[1])],
        tasks=[dict(session=s[0], task=s[1], status=st, first_missing=f) for s, (st, f) in zip((A, B), statuses)],
        violations=violations, availability=availability)
    want = dict(stream=stream, cells={m: cells for m in MODELS},
                without_stream={m: {q: dict(conclusion=c, open=list(o)) for q, (c, o) in without.items()}
                                for m in MODELS})
    d = HERE / 'examples' / name
    d.mkdir(parents=True, exist_ok=True)
    (d / 'expected_stream.json').write_bytes((json.dumps(want, indent=1, sort_keys=True) + '\n').encode('ascii'))


Q0_PASS = cell(12, 12, 12, 'met_counts', 'pass')
Q1_PASS = cell(3, 3, 3, 'met_counts', 'pass')
Q1_LOST = cell(3, 0, 0, 'fail', 'open', ['stream_incomplete'], 3)
LOST3 = [3, 4, 5, 6, 7, 8]

for name, sig, kind in (('s63_kill_w3', KILL, 'estimator'), ('s63_close_w3', CLOSE, 'channel'),
                        ('s63_close_rc1_w3', dict(CLOSE, returncode=1), 'channel'),
                        ('s63_stub_partial_w3', STUB, 'estimator')):
    case(name, (OK, None), (sig, kind), [('complete', None), ('break_confirmed', 3)],
         {'0': Q0_PASS, '1': Q1_LOST}, {'0': ('pass', []), '1': ('fail', [])},
         [violation(B, 'b2', kind, 3, LOST3, 3, {'1': 3}, 'stream_incomplete', [(1, Q1_LOST)], [500 * MS])],
         avail(kind, 6))

case('s63_tail_only', (OK, None), (KILL, 'estimator'), [('complete', None), ('break_confirmed', 6)],
     {'0': Q0_PASS, '1': Q1_PASS}, {'0': ('pass', []), '1': ('pass', [])},
     [violation(B, 'b2', 'estimator', 6, [6, 7, 8], 3, {}, 'tail_only', [], [500 * MS])],
     avail('estimator', 3))

case('s63_receipt_dropped', (OK, None), (OK, None), [('single_missing', None), ('complete', None)],
     {'0': cell(12, 11, 11, 'met_counts', 'pass'), '1': Q1_PASS}, {'0': ('pass', []), '1': ('pass', [])},
     [], avail())

Q0_LOST = cell(12, 11, 11, 'met_counts', 'open', ['stream_incomplete'], 1)
case('s63_close_w10', (CLOSE, 'channel'), (OK, None), [('break_confirmed', 10), ('complete', None)],
     {'0': Q0_LOST, '1': Q1_PASS}, {'0': ('pass', []), '1': ('pass', [])},
     [violation(A, 'b1', 'channel', 10, [10, 11, 12, 13], 3, {'0': 1}, 'stream_incomplete', [(0, Q0_LOST)], [])],
     avail('channel', 4))
# F5 (findings of V5, S63_README.md, section "F5")
case('s63_exit_after_complete', (dict(OK, returncode=1, killed_at_stop=True), None), (dict(OK, returncode=2), None),
     [('complete', None), ('complete', None)], {'0': Q0_PASS, '1': Q1_PASS}, {'0': ('pass', []), '1': ('pass', [])},
     [], avail(exits=2, killed=1))

Q1_UNKNOWN = cell(3, 0, 0, 'fail', 'open', ['stream_unknown'], 0, 3)
case('s63_nolog_b2', (OK, None), (NOLOG, 'unknown'), [('complete', None), ('unknown', None)],
     {'0': Q0_PASS, '1': Q1_UNKNOWN}, {'0': ('pass', []), '1': ('fail', [])},
     [violation(B, 'b2', 'unknown', None, [], 3, {'1': 3}, 'stream_unknown', [(1, Q1_UNKNOWN)], [500 * MS],
                status='unknown', unconfirmed=LOST3)],
     avail('unknown', 6))
print('written')
