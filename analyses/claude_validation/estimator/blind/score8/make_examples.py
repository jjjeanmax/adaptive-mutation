"""Build the synthetic inputs of examples/<case>/ (not expected.json, not README.md: those are written by hand).

Times in the specs are milliseconds on the task scale. Receipts default to cut + 20 ms with the two clock
readings 1 us apart and 1 us resolution, so error_ns = 2000. Run: python -I make_examples.py [case ...]
"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from score8 import MODELS, REGISTERED, STREAM_KEY, pack, sha  # noqa: E402  (own module, canonical JSON only)

MS = 1_000_000
CUT = 200 * MS


class Ns(int):
    """A time given to the nanosecond in a spec whose other times are milliseconds (m60_exact)."""


def ns(v):
    return int(v) if isinstance(v, Ns) else v * MS


def answer(q):
    if q == 6:
        return dict(possible=list(range(6)), reason='uncertain', probabilities=[.5, .5, 0., 0., 0., 0.])
    return dict(possible=[q], reason='supported', probabilities=[float(i == q) for i in range(6)])


def task(tid, block, windows, spans, changes, calls, cond='u1', batch=0, role='routine', opened=True,
         verified=True, receipts=None):
    """changes: (kind, rule, before, after, t_ms, first_ms); before '-' means absent (open rows)."""
    if not isinstance(calls, dict):
        calls = dict.fromkeys(MODELS, calls)
    assert all(len(v) == windows for v in calls.values()), tid
    return dict(id=tid, session=('sess' + block).ljust(12, '0'), task=('task' + tid).ljust(12, '0'),
                block=block, windows=windows, spans=spans, changes=changes, calls=calls, cond=cond,
                batch=batch, role=role, opened=opened, verified=verified, receipts=receipts or {})


def routine(tid, block, close_ms, **kw):
    n = -(-close_ms * MS // CUT) + 3
    return task(tid, block, n, [(0, n * 200, 0)],
                [('open', 'Ш1', '-', 0, 0, None), ('close', 'З7', 0, 0, close_ms, None)],
                kw.pop('calls', [0] * n), **kw)


def receipt(row, k, delay=20, gap=1000, res=1000, before=True, row_tamper=False, model_tamper=None, at_ns=None):
    after = k * CUT + delay * MS if at_ns is None else at_ns  # at_ns: receipt time to the nanosecond (message 60)
    fps = {m: sha(pack(dict(session=row['session'], task=row['task'], window=k, selection=MODELS[m],
                            answer=row['answers'][m]))) for m in MODELS}
    if model_tamper:
        fps[model_tamper] = 'f' * 64
    return dict(session=row['session'], task=row['task'], window=k, before_ns=after - gap if before else None,
                after_ns=after, resolution_ns=res, row_sha256='e' * 64 if row_tamper else sha(pack(row)),
                fingerprints=fps)


def build(name, tasks, batches, conditions=('u1',), topup=(1, 1, 0), limits=([1, 10], [1, 10]),
          swap_in_schedule=None, extra_receipts=(), unused=(), stream=None):
    d = HERE / 'examples' / name
    keep = {p.name: p.read_bytes() for p in d.glob('*')
            if p.name in ('README.md', 'expected.json', 'expected_stream.json')}
    if d.exists():
        shutil.rmtree(d)
    (d / 'schedules').mkdir(parents=True)
    for k, v in keep.items():
        (d / k).write_bytes(v)
    by_id = {t['id']: t for t in list(tasks) + list(unused)}
    plan = pack(dict(version='blind-windows/1', models=MODELS, observation_sha256='0' * 64,
                     tasks=[dict(session=t['session'], task=t['task'], windows=t['windows']) for t in tasks]))
    rows = [dict(session=t['session'], task=t['task'], window=k,
                 answers={m: answer(t['calls'][m][k - 1]) for m in MODELS})
            for t in tasks for k in range(1, t['windows'] + 1)]
    answers = pack(dict(version='blind-decisions/1', plan_sha256=sha(plan), models=MODELS, rows=rows))
    labels = b''.join(pack(dict(session=t['session'], task=t['task'],
                                intervals=[dict(start_ns=ns(a), stop_ns=ns(b), phase=q) for a, b, q in t['spans']]))
                      for t in tasks)
    pins, order = [], []
    for j, batch in enumerate(batches):
        order = order + batch
        listed = list(order)
        if swap_in_schedule is not None and j >= swap_in_schedule:
            listed[0], listed[1] = listed[1], listed[0]
        blob = pack(dict(version='phase-schedule/1', conditions=list(conditions),
                         tasks=[dict(session=by_id[i]['session'], task=by_id[i]['task'], condition=by_id[i]['cond'])
                                for i in listed]))
        (d / 'schedules' / ('schedule_%d.json' % j)).write_bytes(blob)
        pins.append(sha(blob))
        if set(order) == {t['id'] for t in tasks}:
            used = listed
    conditions_blob = pack(dict(version='phase-conditions/1', conditions=list(conditions),
                                tasks=[dict(session=by_id[i]['session'], task=by_id[i]['task'],
                                            condition=by_id[i]['cond'], binding_verified=by_id[i]['verified'])
                                       for i in used]))
    keys = {t['id']: hashlib.sha256((name + '/' + t['id']).encode()).hexdigest()[:32] for t in tasks}
    holder = pack(dict(version='score8-holder/1', schedule_pins=pins,
                       topup=dict(K=topup[0], B=topup[1], M=topup[2]),
                       limits=dict(null_windows=limits[0], whole_tasks=limits[1]),
                       tasks=[dict(session=t['session'], task=t['task'], key=keys[t['id']], block=t['block'],
                                   batch=t['batch'], role=t['role'], opened=t['opened']) for t in tasks]))
    changes = b''
    for t in tasks:
        for kind, rule, before, after, at, first in t['changes']:
            row = dict(task=keys[t['id']], kind=kind, rule=rule, state_after=after, t_change_ns=ns(at),
                       first_task_ns=None if first is None else ns(first))
            if before != '-':
                row['state_before'] = before
            changes += pack(row)
    lines = []
    index = {(r['session'], r['task'], r['window']): r for r in rows}
    for t in tasks:
        for k in range(1, t['windows'] + 1):
            row = index[t['session'], t['task'], k]
            for spec in t['receipts'].get(k, [{}]):
                lines.append(receipt(row, k, **spec))
    for tid, k, spec in extra_receipts:
        t = by_id[tid]
        lines.append(dict(session=t['session'], task=t['task'], window=k, before_ns=k * CUT, after_ns=k * CUT + 1000,
                          resolution_ns=1000, row_sha256='0' * 64, fingerprints=dict.fromkeys(MODELS, '0' * 64)))
    files = {'plan.json': plan, 'answers.json': answers, 'labels.jsonl': labels,
             'conditions.json': conditions_blob, 'holder.json': holder, 'changes.jsonl': changes,
             'receipts.jsonl': b''.join(pack(x) for x in lines)}
    for k, v in files.items():
        (d / k).write_bytes(v)
    out = subprocess.run([sys.executable, '-I', str(HERE / 'score8.py'), 'derive', str(d)],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    # sums registered in the channel at T1, T2, T3 (plan 6, steps 4, 6, 6a)
    sealed = json.loads((d / 'mismatches.json').read_bytes())
    files['clock.json'] = (d / 'clock.json').read_bytes()
    files['mismatches.json'] = (d / 'mismatches.json').read_bytes()
    reg = {key: sha(files[f]) for key, f in REGISTERED.items()}
    if stream is not None:  # message 63: stream.json registered at T3 with the clock pin
        blob = stream_json(plan, tasks, lines, **stream)
        (d / 'stream.json').write_bytes(blob)
        reg[STREAM_KEY] = sha(blob)
    (d / 'registered.json').write_bytes(pack(dict(reg, version='score8-registered/1',
                                                  mismatched=len(sealed['mismatched']),
                                                  integrity=len(sealed['integrity']))))


BREAKING = ('eof_before_last_window', 'partial_reply_line', 'invalid_reply_line', 'reply_timeout', 'input_refused')
OK = dict(ready_line_ok=True, eof_before_last_window=False, partial_reply_line=False, invalid_reply_line=False,
          reply_timeout=False, input_refused=False, consumer_closed_first=False, killed_at_stop=False, returncode=0,
          stderr_bytes=0, trailing_stdout_bytes=0)


def stream_json(plan, tasks, lines, signals, received):
    """score8-stream/1 as a harness writes it (STREAM63.md). signals: {block: signals, or None = no log};
    received: {task id: windows received on the stream} (default: all planned windows)."""
    have = {(x['session'], x['task'], x['window']) for x in lines}
    out_tasks, lost_by_block = [], {}
    for t in tasks:
        no_log = signals.get(t['block'], OK) is None
        got = sorted(received.get(t['id'], [] if no_log else range(1, t['windows'] + 1)))
        lost = [k for k in range(1, t['windows'] + 1) if k not in got]
        lost_by_block[t['block']] = lost_by_block.get(t['block'], False) or bool(lost)
        status = ('unknown' if no_log else 'break_confirmed' if lost else 'single_missing' if any(
            (t['session'], t['task'], k) not in have for k in range(1, t['windows'] + 1)) else 'complete')
        out_tasks.append(dict(session=t['session'], task=t['task'], block=t['block'], planned=t['windows'],
                              received=got, status=status, first_missing=lost[0] if lost and not no_log else None))
    blocks = []
    for b in sorted({t['block'] for t in tasks}):
        sig = signals.get(b, OK)
        mine = [x for x in out_tasks if x['block'] == b]
        if sig is None:
            kind, sig = 'unknown', dict.fromkeys(OK)
        elif not lost_by_block[b]:
            kind = None   # every window answered: a non-zero exit code is no interruption
        elif sig['consumer_closed_first']:
            kind = 'channel'
        elif ((sig['returncode'] != 0 and not sig['killed_at_stop']) or not sig['ready_line_ok'] or
              any(sig[f] for f in BREAKING)):
            kind = 'estimator'
        else:
            kind = 'channel'
        blocks.append(dict(block=b, log_present=kind != 'unknown', signals=sig,
                           planned_windows=sum(x['planned'] for x in mine),
                           received_windows=sum(len(x['received']) for x in mine), interruption=kind,
                           **{'break': kind in ('estimator', 'channel')}))
    return pack(dict(version='score8-stream/1', plan_sha256=sha(plan), blocks=blocks, tasks=out_tasks))


def r(tid, block, close_ms, calls=None, **kw):
    n = -(-close_ms * MS // CUT) + 3
    return routine(tid, block, close_ms, calls=calls if calls is not None else [0] * n, **kw)


CASES = {}


def case(f):
    CASES[f.__name__] = f
    return f


@case
def base():
    a = task('a', 'b1', 10, [(0, 300, 0), (300, 700, 1), (700, 1100, 2), (1100, 1300, 3), (1300, 2000, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 300, 305), ('change', 'И2', 1, 2, 700, 705),
              ('change', 'И3', 2, 3, 1100, 1105), ('close', 'З7', 3, 0, 1300, None)],
             [0, 1, 1, 2, 2, 3, 0, 0, 0, 0], role='incident')
    build('base', [a, r('b', 'b1', 500)], [['a', 'b']])


def k1_tasks():
    i1 = task('i1', 'm', 7, [(0, 100, 0), (100, 500, 1), (500, 700, 2), (700, 1400, 0)],
              [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 100, 105), ('change', 'И2', 1, 2, 500, 505),
               ('close', 'З7', 2, 0, 700, None)], [1, 1, 2, 0, 0, 0, 0], role='incident')
    u = task('u', 'r', 1, [(0, 200, None)], [], [6], opened=False, verified=False)
    i2 = task('i2', 'n', 7, [(0, 100, 0), (100, 350, 3), (350, 550, 4), (550, 700, 5), (700, 1400, 0)],
              [('open', 'И0', '-', 0, 0, None), ('change', 'И3', 0, 3, 100, 105), ('change', 'И4', 3, 4, 350, 355),
               ('change', 'И5', 4, 5, 550, 555), ('close', 'З7', 5, 0, 700, None)],
              [3, 4, 5, 0, 0, 0, 0], role='incident', batch=1)
    i3 = task('i3', 'p', 4, [(0, 800, 0)], [], [0] * 4, role='incident', batch=2)
    return [i1, r('r1', 'm', 300), r('r2', 'r', 300), u, i2], i3


@case
def k1_schedules():
    tasks, i3 = k1_tasks()
    build('k1_schedules', tasks, [['i1', 'r1', 'r2', 'u'], ['i2'], ['i3']], topup=(1, 1, 2),
          unused=[i3])


@case
def k1_modified_prefix():
    tasks, i3 = k1_tasks()
    build('k1_modified_prefix', tasks, [['i1', 'r1', 'r2', 'u'], ['i2'], ['i3']], topup=(1, 1, 2),
          unused=[i3], swap_in_schedule=1)


@case
def k2_whole_tasks():
    a = task('a', 'b1', 6, [(0, 100, 0), (100, 500, 1), (500, 1200, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 100, 110), ('close', 'З7', 1, 0, 500, None)],
             [1, 1, 0, 0, 0, 0], role='incident')
    b = task('b', 'b1', 5, [(0, 1000, None)], [('open', '8.3', '-', None, 0, None), ('close', 'З7', None, None, 300, None)],
             [0] * 5, verified=False)
    d = task('d', 'b2', 5, [(0, 1000, None)], [('open', 'Ш5', '-', None, 0, None), ('close', 'З7', None, None, 300, None)],
             [0] * 5, role='incident', cond='u2')
    e = task('e', 'b2', 5, [(0, 1000, None)], [('open', 'З11', '-', None, 0, None), ('close', 'З7', None, None, 300, None)],
             [0] * 5, verified=False, cond='u2')
    build('k2_whole_tasks', [a, b, r('c', 'b1', 300), d, e, r('f', 'b2', 300, cond='u2')],
          [['a', 'b', 'c', 'd', 'e', 'f']], conditions=('u1', 'u2'), limits=([1, 10], [1, 2]))


@case
def k2_partial_gaps():
    a = task('a', 'b1', 14,
             [(0, 150, 0), (150, 450, 2), (450, 700, 4), (700, 1100, None), (1100, 1250, 2), (1250, 1290, None),
              (1290, 1500, 2), (1500, 1700, 3), (1700, 2050, None), (2050, 2150, 3), (2150, 2800, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 150, 160), ('change', 'И4', 2, 4, 450, 460),
              ('change', 'З6', 4, None, 700, None), ('change', 'И2', None, 2, 1100, 1110),
              ('change', '5.4', 2, None, 1250, None), ('change', '5.4', None, 2, 1290, 1300),
              ('change', 'И3', 2, 3, 1500, 1510), ('change', 'З12', 3, None, 1700, None),
              ('change', 'И3', None, 3, 2050, 2060), ('close', 'З7', 3, 0, 2150, None)],
             dict(ordered=[2, 2, 4, 6, 6, 2, 6, 3, 3, 3, 0, 6, 6, 6],
                  background=[2, 2, 4, 4, 4, 2, 2, 3, 3, 3, 3, 3, 3, 3]), role='incident')
    b = task('b', 'b1', 6, [(0, 330, 0), (330, 1200, None)],
             [('open', 'Ш1', '-', 0, 0, None), ('change', 'Ш3', 0, None, 330, None),
              ('close', 'З7', None, None, 500, None)],
             dict(ordered=[0, 0, 6, 6, 6, 6], background=[0] * 6))
    rr = task('r', 'b2', 27, [(0, 4100, 0), (4100, 4500, None), (4500, 5400, 0)],
              [('open', 'Ш1', '-', 0, 0, None), ('change', '5.4', 0, None, 4100, None),
               ('change', '5.4', None, 0, 4500, 4510), ('close', 'З7', 0, 0, 4700, None)],
              [0] * 27, cond='u2')
    build('k2_partial_gaps', [a, b, rr], [['a', 'b', 'r']], conditions=('u1', 'u2'))


@case
def k2_routine_blocks():
    i = task('i', 'm1', 5, [(0, 100, 0), (100, 300, 1), (300, 1000, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 100, 105), ('close', 'З7', 1, 0, 300, None)],
             dict(ordered=[1, 0, 6, 6, 6], background=[1, 0, 0, 0, 0]), role='incident')
    six = [6, 6, 6]
    tasks = [r('r1', 'r1', 300, calls=dict(ordered=[0, 1] + six, background=[0] * 5)),
             r('r2', 'r1', 300, calls=dict(ordered=[0, 0] + six, background=[0, 5, 0, 0, 0])),
             r('r3', 'r2', 300, calls=dict(ordered=[0, 0] + six, background=[0] * 5)),
             r('r4', 'm1', 300, calls=dict(ordered=[0, 2] + six, background=[0] * 5)), i]
    build('k2_routine_blocks', tasks, [['r1', 'r2', 'r3', 'r4', 'i']])


@case
def k3_tail_at_cut():
    a = task('a', 'b1', 7, [(0, 100, 0), (100, 500, 2), (500, 800, 5), (800, 1400, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 100, 110), ('change', 'И5', 2, 5, 500, 505),
              ('close', 'З7', 5, 0, 800, None)],
             dict(ordered=[2, 2, 5, 5, 6, 6, 6], background=[2, 2, 5, 5, 5, 5, 5]), role='incident')
    build('k3_tail_at_cut', [a], [['a']])


@case
def k3_closure_between():
    a = task('a', 'b1', 8, [(0, 250, 0), (250, 450, 1), (450, 930, 3), (930, 1600, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 250, 255), ('change', 'И3', 1, 3, 450, 455),
              ('close', 'З7', 3, 0, 930, None)],
             dict(ordered=[0, 1, 3, 3, 3, 6, 6, 6], background=[0, 1, 3, 3, 3, 3, 3, 3]), role='incident')
    build('k3_closure_between', [a], [['a']])


@case
def k3_merge_q0():
    a = task('a', 'b1', 7, [(0, 700, 0), (700, 1400, 0)],
             [('open', 'И0', '-', 0, 0, None), ('close', 'З7', 0, 0, 700, None)],
             dict(ordered=[0, 0, 0, 6, 6, 6, 6], background=[0] * 7), role='incident')
    build('k3_merge_q0', [a], [['a']])


@case
def k3_missing_closure():
    a = task('a', 'b1', 8, [(0, 150, 0), (150, 620, 2), (620, 1600, None)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 150, 160), ('change', 'Ш7', 2, None, 620, None)],
             dict(ordered=[2, 2, 2, 2, 6, 6, 6, 6], background=[2] * 8), role='incident')
    build('k3_missing_closure', [a], [['a']])


@case
def k4_receipts():
    a = task('a', 'b1', 11, [(0, 100, 0), (100, 500, 2), (500, 1500, 3), (1500, 2200, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 100, 110), ('change', 'И3', 2, 3, 500, 510),
              ('close', 'З7', 3, 0, 1500, None)],
             [2, 2, 3, 3, 3, 3, 3, 0, 0, 0, 0], role='incident',
             receipts={1: [dict(delay=260)], 2: [dict(model_tamper='ordered')], 3: [dict(row_tamper=True)],
                       8: [dict(before=False)]})
    build('k4_receipts', [a, r('r', 'b1', 300, receipts={1: []})], [['a', 'r']])


@case
def k4_integrity():
    t = r('r', 'b1', 700, receipts={1: [dict(), dict(delay=300)], 2: [dict(delay=-10)], 3: [dict(gap=-5000)]})
    build('k4_integrity', [t], [['r']], extra_receipts=[('r', 9, None)])


@case
def k1_needless_topup():
    # every class has a block already in batch 0, yet the conditions follow schedule_1
    a = task('a', 'b1', 9, [(0, 200, 0), (200, 400, 1), (400, 600, 2), (600, 800, 3), (800, 1000, 4),
                            (1000, 1200, 5), (1200, 1800, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 200, 205), ('change', 'И2', 1, 2, 400, 405),
              ('change', 'И3', 2, 3, 600, 605), ('change', 'И4', 3, 4, 800, 805), ('change', 'И5', 4, 5, 1000, 1005),
              ('close', 'З7', 5, 0, 1200, None)],
             [0, 1, 2, 3, 4, 5, 0, 0, 0], role='incident')
    build('k1_needless_topup', [a, r('b', 'b2', 300, batch=1)], [['a'], ['b']], topup=(1, 1, 1))


@case
def k3_null_edges():
    # early null before the first opening, closure straight out of a null interval (З6 then З7),
    # a mismatched receipt in a null window and a duplicate receipt in a tail window
    a = task('a', 'b1', 11, [(0, 250, 0), (250, 450, None), (450, 700, 0), (700, 1100, 2), (1100, 1500, None),
                             (1500, 2200, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', '5.4', 0, None, 250, None),
              ('change', '5.4', None, 0, 450, None), ('change', 'И2', 0, 2, 700, 710),
              ('change', 'З6', 2, None, 1100, None), ('close', 'З7', None, 0, 1500, None)],
             dict(ordered=[0, 0, 0, 2, 2, 6, 2, 0, 6, 6, 6], background=[0, 0, 0, 2, 2, 2, 2, 0, 0, 0, 0]),
             role='incident', receipts={6: [dict(model_tamper='ordered')], 10: [dict(), dict(delay=30)]})
    build('k3_null_edges', [a], [['a']])


# ---- Codex message 59: answer in force at the consumer (score8 --consumer); receipts are per row, so a delay
# applies to both models of a window; the models differ only by their answers and by model_tamper.

def back_to_q0(tid, block, close_ms, windows, calls, receipts=None):
    """q0 0-100, q2 100-500, return to q0 at 500 by a change row, closure later inside q0 (merged)."""
    return task(tid, block, windows, [(0, 100, 0), (100, 500, 2), (500, windows * 200, 0)],
                [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 100, 110), ('change', 'И0', 2, 0, 500, 510),
                 ('close', 'З7', 0, 0, close_ms, None)], calls, role='incident', receipts=receipts)


@case
def m59_return_stale():
    # a: from window 3 on every answer arrives 300 ms after its cut (late); b: normal delivery
    a = back_to_q0('a', 'b1', 1300, 10, dict(ordered=[2, 2, 0, 0, 0, 0, 0, 0, 0, 0],
                                             background=[2, 2, 2, 0, 0, 0, 0, 0, 0, 0]),
                   receipts={k: [dict(delay=300)] for k in range(3, 11)})
    b = back_to_q0('b', 'b2', 700, 7, dict(ordered=[2, 2, 0, 0, 0, 0, 0], background=[2, 2, 2, 0, 0, 0, 0]))
    build('m59_return_stale', [a, b], [['a', 'b']])


@case
def m59_after_end():
    # short q0 after q1 (window 2), short q2 (window 3, receipt straddles the end), short q4 (window 4)
    a = task('a', 'b1', 8, [(0, 100, 0), (100, 300, 1), (300, 450, 0), (450, 700, 2), (700, 900, 4), (900, 1600, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 100, 110), ('change', 'И0', 1, 0, 300, 310),
              ('change', 'И2', 0, 2, 450, 460), ('change', 'И4', 2, 4, 700, 710), ('close', 'З7', 4, 0, 900, None)],
             dict(ordered=[1, 0, 2, 4, 0, 0, 0, 0], background=[1, 1, 2, 6, 0, 0, 0, 0]), role='incident',
             receipts={2: [dict(delay=60)], 3: [dict(delay=100, gap=5_000_000)], 4: [dict(delay=150)]})
    build('m59_after_end', [a], [['a']])


@case
def m59_missing_receipt():
    # return to q0 at 500; window 2: ordered fingerprint mismatch; window 3: no receipt; window 4: duplicate
    # receipts (integrity); window 5 arrives after window 6 (out of order)
    a = back_to_q0('a', 'b1', 1100, 9, [2, 2, 0, 0, 0, 0, 0, 0, 0],
                   receipts={2: [dict(model_tamper='ordered')], 3: [], 4: [dict(), dict(delay=30)],
                             5: [dict(delay=300)]})
    build('m59_missing_receipt', [a], [['a']])


@case
def m60_boundaries():
    # Codex message 60: receipt exactly at the end of a phase (hi = stop: window 2; lo = stop: window 3), exactly at
    # expiry cut + 250 ms (hi: window 4; lo: window 5), reverse order (window 8 after window 9, whose six-phase
    # answer arrives first and stays held). No evaluation moment equals an expiry or an end of a receipt interval
    # here: see m60_exact. Error 2000 ns: interval [after - 2000, after + 2000].
    a = task('a', 'b1', 13, [(0, 100, 0), (100, 500, 2), (500, 700, 3), (700, 1900, 1), (1900, 2600, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 100, 110), ('change', 'И3', 2, 3, 500, 505),
              ('change', 'И1', 3, 1, 700, 705), ('close', 'З7', 1, 0, 1900, None)],
             dict(ordered=[2, 2, 3, 1, 1, 1, 1, 1, 6, 0, 0, 0, 0], background=[2, 2, 6, 1, 1, 1, 1, 1, 6, 0, 0, 0, 0]),
             role='incident',
             receipts={1: [dict(at_ns=349_998_000)], 2: [dict(at_ns=499_998_000)], 3: [dict(at_ns=700_002_000)],
                       4: [dict(at_ns=1_049_998_000)], 5: [dict(at_ns=1_250_002_000)], 8: [dict(delay=240)],
                       9: [dict(delay=30)]})
    build('m60_boundaries', [a], [['a']])


@case
def m60_exact():
    # V3 review of message 60: evaluation moments that fall exactly on a boundary of the consumer rules.
    # A: q1 ends at 1050 ms + 1 ns, so D_5 = 1050 ms exactly = expiry of window 4 (expired, exclusive);
    # B: receipt of window 7 starts exactly at the cut of window 8 (1600): possible holder, uncertain;
    # C: receipt of window 6 ends exactly at the cut of window 7 (1400): surely received, the only holder;
    # D: window 8 correct and in force (1620 to 1850), the six-phase answer of window 9 arrives at 1820 in the
    #    normal order and replaces it; E: q3 [500, 600) ends on the cut of window 3 (left label q3), answer 3 is
    #    received at 620 after the end: no_match without the late-receipt flag (only cuts strictly inside count).
    # Both models answer the same; error 2000 ns: interval [after - 2000, after + 2000].
    edge = Ns(1_050_000_001)
    a = task('a', 'b1', 13, [(0, 100, 0), (100, 500, 2), (500, 600, 3), (600, edge, 1), (edge, 1900, 4),
                             (1900, 2600, 0)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И2', 0, 2, 100, 110), ('change', 'И3', 2, 3, 500, 505),
              ('change', 'И1', 3, 1, 600, 605), ('change', 'И4', 1, 4, edge, 1060), ('close', 'З7', 4, 0, 1900, None)],
             [2, 2, 3, 1, 1, 4, 4, 4, 6, 0, 0, 0, 0], role='incident',
             receipts={5: [dict(delay=60)], 6: [dict(at_ns=1_399_998_000)], 7: [dict(at_ns=1_600_002_000)]})
    build('m60_exact', [a], [['a']])


def s63_tasks(drop_a=(), drop_b=()):
    """S63_README.md: a routine (b1, close 2000, N = 13, q0); b incident (b2, N = 8, q0 [0, 500), q1 [500, 1600)).
    drop_*: windows without a receipt line."""
    a = r('a', 'b1', 2000, receipts={k: [] for k in drop_a})
    b = task('b', 'b2', 8, [(0, 500, 0), (500, 1600, 1)],
             [('open', 'И0', '-', 0, 0, None), ('change', 'И1', 0, 1, 500, None)],
             [0, 0, 1, 1, 1, 1, 1, 1], role='incident', receipts={k: [] for k in drop_b})
    return [a, b]


def s63(name, signals, received, drop_a=(), drop_b=()):
    build(name, s63_tasks(drop_a, drop_b), [['a', 'b']], stream=dict(signals=signals, received=received))


KILL = dict(OK, returncode=1, eof_before_last_window=True)


@case
def s63_kill_w3():
    s63('s63_kill_w3', {'b2': KILL}, {'b': [1, 2]}, drop_b=range(3, 9))


CLOSE = dict(OK, consumer_closed_first=True)


@case
def s63_close_w3():
    s63('s63_close_w3', {'b2': CLOSE}, {'b': [1, 2]}, drop_b=range(3, 9))


@case
def s63_stub_partial_w3():
    s63('s63_stub_partial_w3', {'b2': dict(OK, returncode=3, partial_reply_line=True)}, {'b': [1, 2]},
        drop_b=range(3, 9))


@case
def s63_tail_only():
    s63('s63_tail_only', {'b2': KILL}, {'b': [1, 2, 3, 4, 5]}, drop_b=range(6, 9))


@case
def s63_receipt_dropped():
    s63('s63_receipt_dropped', {}, {}, drop_a=[3])


@case
def s63_close_w10():
    s63('s63_close_w10', {'b1': CLOSE}, {'a': range(1, 10)}, drop_a=range(10, 14))


# F5 (findings of V5): exit code after a complete stream, exit code after the consumer's own close, block without log

@case
def s63_exit_after_complete():
    # every window answered; b1 killed by the consumer at stop (code 1), b2 exits with code 2 by itself
    s63('s63_exit_after_complete', {'b1': dict(OK, returncode=1, killed_at_stop=True), 'b2': dict(OK, returncode=2)},
        {})


@case
def s63_close_rc1_w3():
    # the consumer closes the input of b2 before window 3; the estimator then exits with code 1
    s63('s63_close_rc1_w3', {'b2': dict(CLOSE, returncode=1)}, {'b': [1, 2]}, drop_b=range(3, 9))


@case
def s63_nolog_b2():
    # b2 without log; receipt lines of b windows 1, 2 kept (from elsewhere than the log), 3-8 absent
    s63('s63_nolog_b2', {'b2': None}, {'b': []}, drop_b=range(3, 9))


if __name__ == '__main__':
    for name in sys.argv[1:] or CASES:
        CASES[name]()
        print('built', name)
