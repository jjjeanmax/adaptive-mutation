"""Harness F (live61): line stream of live92.py, one process per block, reconciliation of the stream with the
registered plan from observable signals only, receipts checked by live92.receipt itself, score8 of the branch.

B5 (Codex message 63): stream_record() writes stream.json (score8-stream/1, score8/STREAM63.md) from the observed
part of the block logs; score8_dir registers its SHA-256 and runs score8 with --live. Every run is scored twice:
score8/ with stream.json and score8_without_stream/ without it (the program before message 63); the summary gives
both and checks that nothing but conclusion, open, stream_lost, stream_unknown and the block stream differs. The old
reconciliation is kept as reconcile.json (it was stream.json before B5).

F5 (findings of V5): Block.stop() records killed_at_stop (the consumer's own kill after STOP_WAIT_S); stream_record
writes consumer_closed_first and killed_at_stop, gives an interruption only to a block with a window lost on the
stream (a non-zero exit code after a complete stream is no break) and marks a block without log as unknown with no
confirmed break (tasks with status unknown).

Fixes over harness L (findings of LV):
  1. a reply line cut inside (no final LF) or not JSON is caught: broken = 'invalid_reply', non-delivery for that
     window and every later planned window of the block; the block log is written in a finally clause; a block
     without a log is reconciled as incomplete with all its planned windows undelivered;
  2. reconcile() reads the registered plan.json bytes, checks their SHA-256 against registered.json, matches tasks by
     (session, task) and uses only observable signals of the block log (ready line, reply lines, EOF, exit code,
     trailing stdout, stderr), never the harness section of the log (break flag, reasons, interruption);
  3. every received window is checked after the block by live92.receipt itself (receipt_check.py in a subprocess,
     live92.py:70-85 at 1009228); the harness's own record (fingerprint formula of blind_timing.py:22-24) must equal
     the record live92.receipt returns; a window it rejects is not delivered;
  4. the private copy of 1009228 and the pinned score8 of f49b009 come from build_copy.py (git); the branch score8 is
     an argument, its SHA-256 is recorded and a snapshot of its bytes is what runs.

Standard library only. Codex code (live92.py --stream, blind_windows.predict, live92.receipt) runs only as a
subprocess under python -I -B from the private copy. Everything here is synthetic: no measurement, nothing for the
pilot or the final count. Labels are synthetic and exist only for q0 purposes of the check.

Clock: time.perf_counter_ns() of this process (Windows: QueryPerformanceCounter). Opening of every task, due time of
every window and the readings around every read are taken from it.

Run: python -I -B harness.py SRC_DIR SCORE8_PATH OUT_DIR VARIANT
    SRC_DIR: output of build_copy.py; SCORE8_PATH: score8.py of the branch; VARIANT: inner | tail
"""
import base64
import hashlib
import json
import math
import queue
import random
import shutil
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HELPER = HERE / 'batch_helper.py'
RECEIPT_CHECK = HERE / 'receipt_check.py'
STUB = HERE / 'stub' / 'partial_reply.py'
PIN = '166e1946014adf3f954ed8a945e6a046a5f76147bd3e80543157ed8d0041d488'
PY = sys.executable
MS = 1_000_000
CUT = 200 * MS
TAIL = 3
REPLY_TIMEOUT_S = 10.0
STOP_WAIT_S = 15.0
MODELS = {'ordered': '7eb58d934a0ce07676751ecbca3875997c2b70a1ff032cb3b34e23cea38683f5',
          'background': '0c493f776cd7fbbe49e41cb6177c489ac755365325350c79446fdce570e529f0'}

CLOCK = time.perf_counter_ns
CLOCK_INFO = time.get_clock_info('perf_counter')
RES = max(1, math.ceil(CLOCK_INFO.resolution * 1e9))


def pack(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pid(prefix, name):
    return (prefix + name).ljust(24, '0')


def paths(src):
    src = Path(src)
    copy = src / 'copy1009228'
    return dict(copy=copy, lab=copy / 'experiments' / 'article2-attack-state-lab-v02',
                analysis=copy / 'analyses' / 'article_chain_20261221',
                live=copy / 'analyses' / 'article_chain_20261221' / 'live92.py')


def line_of(path, text):
    """file:line of the first line that contains text (references are taken from the code that runs)."""
    for i, s in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        if text in s:
            return i
    return None


# ---------------------------------------------------------------- synthetic plan (2 blocks, interleaved tasks)

BLOCKS = [
    dict(block='blk1', session=pid('synthsess', 'b1'),
         tasks=[dict(name='t1', windows=8, offset_ms=0), dict(name='t2', windows=6, offset_ms=30)]),
    dict(block='blk2', session=pid('synthsess', 'b2'),
         tasks=[dict(name='t3', windows=10, offset_ms=15), dict(name='t4', windows=5, offset_ms=55)]),
]
# source failures and an empty window (synthetic). inner: failures inside the scored windows (as in LIVE92.md);
# tail: the same kinds of failure in the last 3 windows, so that a complete run can reach 'pass' for ordered q0.
FAULTS = {'inner': ({('t1', 3): 'auth', ('t3', 2): 'flow'}, {('t2', 4)}),
          'tail': ({('t1', 6): 'auth', ('t3', 8): 'flow'}, {('t2', 4)})}


def events(task, k, variant):
    dropped, empty = FAULTS[variant]
    rng = random.Random('%s/%d' % (task, k))
    flags = dict(http=True, flow=True, auth=True)
    if (task, k) in dropped:
        flags[dropped[task, k]] = False
    if (task, k) in empty:
        return flags, []
    left, right = (k - 1) * CUT, k * CUT
    n = rng.randint(1, 4)
    times = sorted(rng.randrange(left, right) for _ in range(n))
    if k % 3 == 1:
        times[0] = left          # left boundary belongs to this window
    if k % 3 == 2:
        times[-1] = right - 1    # 1 ns before the right boundary
    out = []
    for t in times:
        source = rng.choice([s for s, on in flags.items() if on])
        e = dict(source=source, received_ns=t, occurred_ns=max(0, t - rng.randrange(0, 5 * MS)))
        if source == 'http':
            e.update(method=rng.choice(['GET', 'POST', 'other']), status=rng.choice([200, 201, 401, 403, 404, 500]),
                     bytes=rng.randrange(0, 5000))
        elif source == 'flow':
            e.update(bytes=rng.randrange(0, 100000))
        else:
            e.update(success=rng.random() < .8)
        out.append(e)
    return flags, out


def build_plan(variant, blocks=BLOCKS):
    tasks, schedule = [], []
    for b in blocks:
        for t in b['tasks']:
            t = dict(t, session=b['session'], task=pid('synthtask', t['name']), block=b['block'])
            tasks.append(t)
            for k in range(1, t['windows'] + 1):
                flags, ev = events(t['name'], k, variant)
                row = dict(session=t['session'], task=t['task'], window=k, sources=flags, events=ev)
                schedule.append((t['offset_ms'] * MS + k * CUT, b['block'], t['name'], k, row))
    schedule.sort(key=lambda x: (x[0], x[1], x[2]))
    observations = b''.join(pack(x[4]) for x in schedule)
    plan = pack(dict(version='blind-windows/1', models=MODELS,
                     tasks=[dict(session=t['session'], task=t['task'], windows=t['windows']) for t in tasks],
                     observation_sha256=sha(observations)))
    return tasks, schedule, observations, plan


# ---------------------------------------------------------------- one process per block

class Block:
    """A block process with a reader thread (so that a silent process cannot hang the harness) and stderr in a file."""

    def __init__(self, cmd, stderr_path):
        self.stderr_file = open(stderr_path, 'xb')
        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr_file)
        except BaseException:
            self.stderr_file.close()
            raise
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                self.lines.put(line)
        except (OSError, ValueError):
            pass
        self.lines.put(None)  # EOF

    def get(self, timeout=None):
        try:
            return 'line', self.lines.get(timeout=REPLY_TIMEOUT_S if timeout is None else timeout)
        except queue.Empty:
            return 'timeout', None

    def stop(self):
        """Close input, wait, kill if needed; returns (exit code, killed here). Called in finally. A kill here is the
        consumer's own action at the end of the block (observed as killed_at_stop), not a signal of the estimator."""
        killed = False
        try:
            if not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            rc = self.proc.wait(timeout=STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            killed = True
            rc = self.proc.wait(timeout=15)
        self.reader.join(timeout=15)
        try:
            self.proc.stdout.close()
        except OSError:
            pass
        self.stderr_file.close()
        return rc, killed


def check_reply(reply, scope):
    """In-stream check of one reply line (subset of live92.receipt; the rest after the block). None if ok."""
    if not reply.endswith(b'\n') or reply.count(b'\n') != 1 or b'\r' in reply:
        return 'no_final_lf'
    try:
        got = json.loads(reply)
    except (ValueError, UnicodeDecodeError):
        return 'invalid_json'
    if not (type(got) is dict and set(got) == {'session', 'task', 'window', 'answers'} and
            (got['session'], got['task'], got['window']) == scope and type(got['answers']) is dict and
            set(got['answers']) == set(MODELS)):
        return 'unexpected_content'
    if pack(got) != reply:
        return 'non_canonical'
    return None


def run_block(block, cmd, mine, opened, interrupt, run_dir, out, ready_box=None):
    """Exchange the planned windows of one block. Log layout:
    observed: ready_line_ok, exchanges [{task, window, session, task_id (the request sent), opened_ns, written,
              write_error, reply_b64 | null, eof, timeout, t_send_ns, before_ns, after_ns}], eof_before_last_window,
              returncode, killed_at_stop (the consumer killed the process in stop() after STOP_WAIT_S),
              trailing_stdout_bytes, stderr_bytes, stderr_tail
    harness:  broken, nondelivery [{task, window, reason}], interrupt, exception   (never read by reconcile)
    """
    log = dict(block=block, command=[Path(c).name if i else 'python' for i, c in enumerate(cmd)],
               observed=dict(ready_line_ok=False, exchanges=[], eof_before_last_window=False, returncode=None,
                             killed_at_stop=False, trailing_stdout_bytes=0, stderr_bytes=0, stderr_tail=''),
               harness=dict(broken=None, nondelivery=[], interrupt=interrupt, exception=None))
    obs, har = log['observed'], log['harness']
    proc = None
    eof_seen = False
    try:
        proc = Block(cmd, run_dir / ('%s.stderr' % block))
        kind, first = proc.get(timeout=60)
        obs['ready_line_ok'] = kind == 'line' and first == pack({'ready': PIN})
        if first is None:
            eof_seen = True
        if ready_box is not None:
            ready_box.wait()  # common origin after both blocks are ready
        t0 = ready_box.t0 if ready_box is not None else CLOCK() + 50 * MS
        if not obs['ready_line_ok']:
            har['broken'] = 'no_ready_line'
        for _, _, name, k, row in mine:
            origin = t0 + opened[name]
            if har['broken'] is not None:
                har['nondelivery'].append(dict(task=name, window=k, reason='after_break'))
                continue
            due = origin + k * CUT
            while (rest := due - CLOCK()) > 0:
                time.sleep(rest / 1e9)
            ex = dict(task=name, window=k, session=row['session'], task_id=row['task'], opened_ns=origin,
                      written=False, write_error=None, reply_b64=None, eof=False, timeout=False, t_send_ns=None,
                      before_ns=None, after_ns=None)
            obs['exchanges'].append(ex)
            if interrupt and (interrupt[1], interrupt[2]) == (name, k):
                if interrupt[0] == 'kill':
                    proc.proc.kill()
                    proc.proc.wait(timeout=15)
                else:
                    proc.proc.stdin.close()
            ex['t_send_ns'] = CLOCK()
            try:
                proc.proc.stdin.write(pack(row))
                proc.proc.stdin.flush()
                ex['written'] = True
            except (OSError, ValueError) as e:
                ex['write_error'] = type(e).__name__
            if not ex['written']:
                har['broken'] = 'write_failed'
                har['nondelivery'].append(dict(task=name, window=k, reason='write_failed'))
                continue
            ex['before_ns'] = CLOCK()
            kind, reply = proc.get()
            ex['after_ns'] = CLOCK()
            if kind == 'timeout':
                ex['timeout'] = True
                har['broken'] = 'reply_timeout'
                har['nondelivery'].append(dict(task=name, window=k, reason='reply_timeout'))
                continue
            if reply is None:
                ex['eof'] = eof_seen = True
                har['broken'] = 'eof_from_process'
                har['nondelivery'].append(dict(task=name, window=k, reason='no_reply'))
                continue
            ex['reply_b64'] = base64.b64encode(reply).decode('ascii')
            bad = check_reply(reply, (row['session'], row['task'], k))
            if bad is not None:
                har['broken'] = 'invalid_reply'
                har['nondelivery'].append(dict(task=name, window=k, reason='invalid_reply:' + bad))
                continue
    except BaseException as e:  # noqa: BLE001  the log is kept whatever happens
        har['exception'] = type(e).__name__
        raise
    finally:
        obs['eof_before_last_window'] = eof_seen
        if proc is not None:
            obs['returncode'], obs['killed_at_stop'] = proc.stop()
            rest = []
            while True:
                try:
                    x = proc.lines.get_nowait()
                except queue.Empty:
                    break
                if x is not None:
                    rest.append(x)
            obs['trailing_stdout_bytes'] = sum(len(x) for x in rest)
            err = (run_dir / ('%s.stderr' % block)).read_bytes()
            obs['stderr_bytes'] = len(err)
            obs['stderr_tail'] = err[-200:].decode('utf-8', errors='replace')
        (run_dir / ('block_%s.json' % block)).write_bytes(pack(log))
        out[block] = log


class ReadyBox:
    """Both block processes ready before the common origin t0."""

    def __init__(self, n):
        self.barrier = threading.Barrier(n, action=self._origin)
        self.t0 = None

    def _origin(self):
        self.t0 = CLOCK() + 50 * MS

    def wait(self):
        self.barrier.wait(timeout=120)


def run_live(run_dir, live, tasks, schedule, interrupt=None, commands=None, blocks=BLOCKS):
    """interrupt: None or (mode, task_name, k, block); mode kill / close before window k of that task.
    commands: optional {block: argv} to replace the live92 process of a block (stub)."""
    out, box = {}, ReadyBox(len(blocks))
    threads = []
    for b in blocks:
        cmd = (commands or {}).get(b['block']) or [PY, '-I', '-B', str(live), '--stream']
        mine = [x for x in schedule if x[1] == b['block']]
        opened = {t['name']: t['offset_ms'] * MS for t in tasks if t['block'] == b['block']}
        it = interrupt if interrupt and interrupt[3] == b['block'] else None
        threads.append(threading.Thread(target=run_block, args=(b['block'], cmd, mine, opened, it, run_dir, out, box)))
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return out


# ---------------------------------------------------------------- receipts

def own_receipt(row, reply, opened, before, after):
    """The harness's own record: format of live92.receipt (live92.py:83-85), fingerprint of blind_timing.py:22-24."""
    got = json.loads(reply)
    fps = {m: sha(pack(dict(session=got['session'], task=got['task'], window=got['window'], selection=MODELS[m],
                            answer=got['answers'][m]))) for m in MODELS}
    return dict(session=row['session'], task=row['task'], window=row['window'], before_ns=before - opened,
                after_ns=after - opened, resolution_ns=RES, row_sha256=sha(reply), fingerprints=fps)


def make_receipts(run_dir, analysis, logs, schedule):
    """Every exchange with a reply that passed the in-stream check goes through live92.receipt (subprocess).
    Returns (receipts in order of the after reading, counts)."""
    rows = {(x[1], x[2], x[3]): x[4] for x in schedule}
    items, own = [], []
    for b, log in sorted(logs.items()):
        bad = {(n['task'], n['window']) for n in log['harness']['nondelivery']}
        for ex in log['observed']['exchanges']:
            if ex['reply_b64'] is None or (ex['task'], ex['window']) in bad:
                continue
            row = rows[b, ex['task'], ex['window']]
            reply = base64.b64decode(ex['reply_b64'])
            items.append(dict(expected=row, reply_b64=ex['reply_b64'], opened_ns=ex['opened_ns'],
                              before_ns=ex['before_ns'], after_ns=ex['after_ns'], resolution_ns=RES))
            own.append((ex['after_ns'], b, ex['task'], own_receipt(row, reply, ex['opened_ns'], ex['before_ns'],
                                                                   ex['after_ns'])))
    inp, outp = run_dir / 'receipt_check_in.jsonl', run_dir / 'receipt_check_out.jsonl'
    inp.write_bytes(b''.join(pack(x) for x in items))
    r = subprocess.run([PY, '-I', '-B', str(RECEIPT_CHECK), str(analysis), str(inp), str(outp)],
                       capture_output=True, timeout=300)
    assert r.returncode == 0, r.stderr.decode(errors='replace')[-2000:]
    checked = [json.loads(x) for x in outp.read_bytes().splitlines()]
    assert len(checked) == len(own)
    accepted, rejected, equal = [], [], 0
    for (t, b, name, mine), res in zip(own, checked):
        if res['ok']:
            equal += int(pack(res['receipt']) == pack(mine))
            accepted.append((t, b, name, res['receipt']))
        else:
            rejected.append(dict(block=b, task=name, window=mine['window'], error=res['error']))
            logs[b]['harness']['nondelivery'].append(dict(task=name, window=mine['window'],
                                                          reason='receipt_rejected'))
    accepted.sort(key=lambda x: x[0])
    return accepted, dict(checked=len(checked), accepted=len(accepted), rejected=len(rejected),
                          own_equal_to_live92_receipt=equal, rejected_windows=rejected)


# ---------------------------------------------------------------- reconciliation with the registered plan

def reconcile(plan_bytes, registered_plan_sha, holder_bytes, log_dir, receipts_blob):
    """Stream reconciliation from observable signals only. Reads block_<block>.json files from log_dir and uses only
    their 'observed' part. A block without a log is incomplete with all its planned windows undelivered."""
    if sha(plan_bytes) != registered_plan_sha:
        return dict(verdict='plan_sha_mismatch', plan_sha256=sha(plan_bytes), registered=registered_plan_sha)
    plan = json.loads(plan_bytes)
    planned = {(t['session'], t['task']): t['windows'] for t in plan['tasks']}
    holder = json.loads(holder_bytes)
    block_of = {(t['session'], t['task']): t['block'] for t in holder['tasks']}
    assert set(block_of) == set(planned), 'holder and plan list different tasks'
    got = {}
    for raw in receipts_blob.splitlines():
        r = json.loads(raw)
        got.setdefault((r['session'], r['task']), []).append(r['window'])
    res = dict(verdict='complete', plan_sha256=sha(plan_bytes), blocks=[], tasks=[])
    answered = {}
    for block in sorted(set(block_of.values())):
        path = Path(log_dir) / ('block_%s.json' % block)
        scopes = [s for s in planned if block_of[s] == block]
        if not path.exists():
            res['blocks'].append(dict(block=block, log_present=False, broken=True, signals=['no_log']))
            res['verdict'] = 'incomplete'
            continue
        obs = json.loads(path.read_bytes())['observed']
        partial = missing_on_stream = 0
        for ex in obs['exchanges']:
            if ex['reply_b64'] is None:
                continue
            reply = base64.b64decode(ex['reply_b64'])
            if not reply.endswith(b'\n'):
                partial += 1
                continue
            try:
                row = json.loads(reply)
                scope = (row['session'], row['task'])
                k = row['window']
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                continue
            if scope in planned and block_of[scope] == block:
                answered.setdefault(scope, set()).add(k)
        for s in scopes:
            missing_on_stream += len(set(range(1, planned[s] + 1)) - answered.get(s, set()))
        signals = []
        if not obs['ready_line_ok']:
            signals.append('no_ready_line')
        if missing_on_stream:
            signals.append('missing_windows_on_stream')
        if partial:
            signals.append('partial_reply_line')
        if obs['eof_before_last_window']:
            signals.append('eof_before_last_window')
        if obs['returncode'] != 0:
            signals.append('exit_code_%s' % obs['returncode'])
        if obs['trailing_stdout_bytes']:
            signals.append('trailing_stdout')
        if obs['stderr_bytes']:
            signals.append('stderr_output')
        res['blocks'].append(dict(block=block, log_present=True, broken=bool(signals), signals=signals,
                                  returncode=obs['returncode'], missing_on_stream=missing_on_stream,
                                  partial_reply_lines=partial, stderr_tail=obs['stderr_tail'][-120:]))
        if signals:
            res['verdict'] = 'incomplete'
    broken = {b['block']: b['broken'] for b in res['blocks']}
    present = {b['block']: b['log_present'] for b in res['blocks']}
    for i, s in enumerate(planned, 1):
        w = got.get(s, [])
        plan_w = set(range(1, planned[s] + 1))
        missing = sorted(plan_w - set(w))
        on_stream = answered.get(s, set()) if present[block_of[s]] else set()
        status = ('complete' if not missing and not set(w) - plan_w and len(w) == len(set(w)) and
                  w == sorted(w) else 'incomplete')
        if status != 'complete':
            res['verdict'] = 'incomplete'
        res['tasks'].append(dict(index=i, session=s[0], task=s[1], block=block_of[s], planned=planned[s],
                                 receipts=len(w), missing=missing, extra=sorted(set(w) - plan_w),
                                 duplicates=len(w) - len(set(w)), in_order=w == sorted(w),
                                 not_answered_on_stream=sorted(plan_w - on_stream),
                                 receipt_missing_after_reply=sorted((plan_w & on_stream) - set(w)),
                                 block_broken=broken[block_of[s]], status=status))
    return res


# ---------------------------------------------------------------- stream.json for score8 (Codex message 63)

STREAM_FLAGS = ('ready_line_ok', 'eof_before_last_window', 'partial_reply_line', 'invalid_reply_line',
                'reply_timeout', 'input_refused', 'consumer_closed_first', 'killed_at_stop')
STREAM_SIGNALS = STREAM_FLAGS + ('returncode', 'stderr_bytes', 'trailing_stdout_bytes')
STREAM_BREAKING = ('eof_before_last_window', 'partial_reply_line', 'invalid_reply_line', 'reply_timeout',
                   'input_refused')


def estimator_stopped(sig):
    """Same rule as score8.estimator_stopped (score8/STREAM63.md, section 3); score8 recomputes and compares."""
    return ((sig['returncode'] != 0 and not sig['killed_at_stop']) or any(sig[f] for f in STREAM_BREAKING) or
            not sig['ready_line_ok'])


def interruption_kind(sig, log_present, lost_any):
    """Same rule as score8.interruption_kind: unknown without log; none if every window was answered on the stream
    (a non-zero exit code then is no interruption); channel if the break began with the consumer closing its own
    end of the input; estimator if a signal of the estimator itself is present; else channel."""
    if not log_present:
        return 'unknown'
    if not lost_any:
        return None
    if sig['consumer_closed_first']:
        return 'channel'
    return 'estimator' if estimator_stopped(sig) else 'channel'


def stream_record(plan_bytes, holder_bytes, log_dir, receipts_blob):
    """score8-stream/1 from observable signals only: the 'observed' part of block_<block>.json (ready line, request
    scope, reply bytes, EOF, timeout, write error, exit code, kill at stop, stderr and trailing stdout sizes), the
    registered plan and holder bytes and the receipt lines. The 'harness' part of the log (break flag, reasons,
    injected interruption) is never read. A window is received on the stream if its reply line passes check_reply
    for the request that was sent. consumer_closed_first: the first failed exchange is a write into the input the
    consumer had closed itself (ValueError). A block without log: every signal null, nothing received, no confirmed
    break (interruption unknown, break false), its tasks have status unknown."""
    planned = {(t['session'], t['task']): t['windows'] for t in json.loads(plan_bytes)['tasks']}
    block_of = {(t['session'], t['task']): t['block'] for t in json.loads(holder_bytes)['tasks']}
    assert set(block_of) == set(planned), 'holder and plan list different tasks'
    have = {(r['session'], r['task'], r['window']) for r in map(json.loads, receipts_blob.splitlines())}
    received = {s: set() for s in planned}
    blocks = []
    for block in sorted(set(block_of.values())):
        path = Path(log_dir) / ('block_%s.json' % block)
        scopes = [s for s in planned if block_of[s] == block]
        if path.exists():
            obs = json.loads(path.read_bytes())['observed']
            sig = dict(ready_line_ok=obs['ready_line_ok'], eof_before_last_window=obs['eof_before_last_window'],
                       partial_reply_line=False, invalid_reply_line=False, reply_timeout=False, input_refused=False,
                       consumer_closed_first=False, killed_at_stop=obs['killed_at_stop'],
                       returncode=obs['returncode'], stderr_bytes=obs['stderr_bytes'],
                       trailing_stdout_bytes=obs['trailing_stdout_bytes'])
            failed = False   # a failed exchange already seen (the first one decides consumer_closed_first)
            for ex in obs['exchanges']:
                sig['reply_timeout'] |= ex['timeout']
                # ValueError: the consumer's own end was closed; any other error: the estimator's end is gone
                sig['input_refused'] |= ex['write_error'] not in (None, 'ValueError')
                if not failed and ex['write_error'] == 'ValueError':
                    sig['consumer_closed_first'] = True
                bad = ex['write_error'] is not None or ex['timeout'] or ex['eof']
                if ex['reply_b64'] is not None:
                    reply = base64.b64decode(ex['reply_b64'])
                    scope = (ex['session'], ex['task_id'])
                    if not reply.endswith(b'\n'):
                        sig['partial_reply_line'] = bad = True
                    elif scope in planned and block_of[scope] == block and \
                            check_reply(reply, scope + (ex['window'],)) is None:
                        received[scope].add(ex['window'])
                    else:
                        sig['invalid_reply_line'] = bad = True
                failed |= bad
        else:
            sig = dict.fromkeys(STREAM_SIGNALS)
        lost_any = any(len(received[s]) < planned[s] for s in scopes)
        kind = interruption_kind(sig, path.exists(), lost_any)
        blocks.append(dict(block=block, log_present=path.exists(), signals=sig,
                           planned_windows=sum(planned[s] for s in scopes),
                           received_windows=sum(len(received[s]) for s in scopes),
                           interruption=kind, **{'break': kind in ('estimator', 'channel')}))
    present = {b['block']: b['log_present'] for b in blocks}
    tasks = []
    for s, n in planned.items():
        lost = sorted(set(range(1, n + 1)) - received[s])
        status = ('unknown' if not present[block_of[s]] else 'break_confirmed' if lost else
                  'single_missing' if any(s + (k,) not in have for k in range(1, n + 1)) else 'complete')
        tasks.append(dict(session=s[0], task=s[1], block=block_of[s], planned=n, received=sorted(received[s]),
                          status=status, first_missing=lost[0] if lost and present[block_of[s]] else None))
    return dict(version='score8-stream/1', plan_sha256=sha(plan_bytes), blocks=blocks, tasks=tasks)


# ---------------------------------------------------------------- score8 inputs (synthetic labels)

def labels_from_calls(t, rows):
    """Synthetic labels built from the batch answers of the ordered model, only so that a complete run can reach
    'pass' and the effect of the interruption is isolated. Closure at (N-4)*CUT + 100 ms, then q0."""
    N = t['windows']
    p = [None]
    for k in range(1, N + 1):
        if k <= N - 4:
            pos = rows[t['task'], k]['answers']['ordered']['possible']
            p.append(pos[0] if len(pos) == 1 else (p[-1] if p[-1] is not None else 0))
        else:
            p.append(0)
    spans, start = [], 0
    for k in range(1, N):
        if p[k] != p[k + 1]:
            spans.append((start, k * CUT + 100 * MS, p[k]))
            start = k * CUT + 100 * MS
    spans.append((start, N * CUT, p[N]))
    t_close = (N - 4) * CUT + 100 * MS
    key = sha(t['task'].encode())[:32]
    rows_c = [dict(task=key, kind='open', rule='synthetic', state_after=spans[0][2], t_change_ns=0)]
    closed = False
    for (_, _, prev), (a, _, q) in zip(spans, spans[1:]):
        if a == t_close:
            rows_c.append(dict(task=key, kind='close', rule='synthetic', state_before=prev, state_after=q,
                               t_change_ns=a))
            closed = True
        else:
            rows_c.append(dict(task=key, kind='change', rule='synthetic', state_before=prev, state_after=q,
                               t_change_ns=a))
    if not closed:
        rows_c.append(dict(task=key, kind='close', rule='synthetic', state_before=0, state_after=0,
                           t_change_ns=t_close))
    lab = dict(session=t['session'], task=t['task'],
               intervals=[dict(start_ns=a, stop_ns=b, phase=q) for a, b, q in spans])
    return lab, rows_c, key


def score8_dir(d, score8, tasks, plan, answers, receipts_blob, log_dir=None):
    """Inputs of score8 in d, derive, registered.json, score --consumer. With log_dir (live run, message 63):
    stream.json from the block logs there, its SHA-256 registered with the others, score --live."""
    (d / 'schedules').mkdir(parents=True)
    rows = {(r['task'], r['window']): r for r in json.loads(answers)['rows']}
    labels, changes, keys = b'', b'', {}
    for t in tasks:
        lab, ch, key = labels_from_calls(t, rows)
        labels += pack(lab)
        changes += b''.join(pack(x) for x in ch)
        keys[t['task']] = key
    sched = pack(dict(version='phase-schedule/1', conditions=['u1'],
                      tasks=[dict(session=t['session'], task=t['task'], condition='u1') for t in tasks]))
    cond = pack(dict(version='phase-conditions/1', conditions=['u1'],
                     tasks=[dict(session=t['session'], task=t['task'], condition='u1', binding_verified=True)
                            for t in tasks]))
    holder = pack(dict(version='score8-holder/1', schedule_pins=[sha(sched)], topup=dict(K=1, B=1, M=0),
                       limits=dict(null_windows=[1, 10], whole_tasks=[1, 10]),
                       tasks=[dict(session=t['session'], task=t['task'], key=keys[t['task']], block=t['block'],
                                   batch=0, role='incident', opened=True) for t in tasks]))
    files = {'plan.json': plan, 'answers.json': answers, 'labels.jsonl': labels, 'changes.jsonl': changes,
             'conditions.json': cond, 'holder.json': holder, 'receipts.jsonl': receipts_blob}
    if log_dir is not None:
        files['stream.json'] = pack(stream_record(plan, holder, log_dir, receipts_blob))
    for name, blob in files.items():
        (d / name).write_bytes(blob)
    (d / 'schedules' / 'schedule_0.json').write_bytes(sched)
    r = subprocess.run([PY, '-I', '-B', str(score8), 'derive', str(d)], capture_output=True, timeout=120)
    if r.returncode:
        return dict(derive_rc=r.returncode, derive_out=r.stdout.decode(errors='replace')[-500:])
    clock, sealed = (d / 'clock.json').read_bytes(), (d / 'mismatches.json').read_bytes()
    files.update({'clock.json': clock, 'mismatches.json': sealed})
    s = json.loads(sealed)
    reg = {'plan_sha256': 'plan.json', 'answers_sha256': 'answers.json', 'labels_sha256': 'labels.jsonl',
           'changes_sha256': 'changes.jsonl', 'conditions_pin': 'conditions.json', 'holder_sha256': 'holder.json',
           'clock_pin': 'clock.json', 'mismatches_sha256': 'mismatches.json'}
    if log_dir is not None:
        reg['stream_sha256'] = 'stream.json'
    (d / 'registered.json').write_bytes(pack(dict({k: sha(files[v]) for k, v in reg.items()},
                                                  version='score8-registered/1', mismatched=len(s['mismatched']),
                                                  integrity=len(s['integrity']))))
    flags = ['--consumer'] + (['--live'] if log_dir is not None else [])
    r = subprocess.run([PY, '-I', '-B', str(score8), 'score', str(d), *flags], capture_output=True, timeout=300)
    (d / 'report.json').write_bytes(r.stdout)
    rep = json.loads(r.stdout)
    if r.returncode:
        return dict(score_rc=r.returncode, error=rep.get('error'))
    return dict(score_rc=0, clock_records=len(json.loads(clock)['records']), mismatched=len(s['mismatched']),
                integrity=len(s['integrity']), report=rep)


def strip_stream(rep):
    """The report without what stream.json may change: the block stream and, per cell, conclusion, open and
    stream_lost, stream_unknown. With and without stream.json the rest must be equal (message 63: counts never
    change)."""
    rep = json.loads(json.dumps(rep))
    rep.pop('stream', None)
    for c in rep['conditions'].values():
        for m in c['models'].values():
            for v in m['cells'].values():
                for f in ('conclusion', 'open', 'stream_lost', 'stream_unknown'):
                    v.pop(f, None)
    return rep


def summarize_score(res, base, recon):
    """Counts only. Cells of score8 with stream.json (live run) and without it (the program before message 63),
    the block stream of score8 without pseudonyms, and the missing windows of the consumer block."""
    if res.get('score_rc') != 0:
        return dict(res, without_stream=dict(base, report=None))
    rep, old = res['report'], base.get('report')
    tinfo = {(t['session'], t['task']): t for t in recon['tasks']}
    index = {(t['session'], t['task']): t['index'] for t in recon['tasks']}

    def cells(r, extra=()):
        return {m: {q: {f: v[f] for f in ('n', 'timely_lower', 'timely_upper', 'excluded', 'status', 'conclusion',
                                          'open') + extra}
                    for q, v in r['conditions']['u1']['models'][m]['cells'].items()} for m in MODELS}
    windows = []
    for w in rep['consumer']['windows']:
        t = tinfo[w['session'], w['task']]
        if w['window'] not in t['missing']:
            continue
        windows.append(dict(task_index=t['index'], window=w['window'], tail=w['tail'], label_class=w['label'],
                            block_broken=t['block_broken'],
                            delivery={m: w['models'][m]['delivery'] for m in MODELS}))
    st = rep['stream']
    stream = dict(
        blocks=st['blocks'],
        tasks=[dict(task_index=index[t['session'], t['task']], status=t['status'], first_missing=t['first_missing'])
               for t in st['tasks']],
        violations=[dict({k: v for k, v in x.items() if k not in ('session', 'task')},
                         task_index=index[x['session'], x['task']]) for x in st['violations']],
        availability=st['availability'])
    return dict(score_rc=0, clock_records=res['clock_records'], mismatched=res['mismatched'],
                integrity=res['integrity'], undelivered=rep['receipts']['undelivered'], missing_windows=windows,
                cells=cells(rep, ('stream_lost', 'stream_unknown')), stream=stream,
                cells_without_stream=None if old is None else cells(old),
                without_stream_rc=base.get('score_rc'),
                other_fields_equal=None if old is None else strip_stream(rep) == strip_stream(old))


def stats(values):
    if not values:
        return None
    return dict(n=len(values), min=min(values), median=statistics.median(values), max=max(values))


def finish(name, run_dir, ctx, logs, receipts, rcheck, t_start, interrupt=None, note=None):
    """score8 directory, then the reconciliation from the registered plan bytes and the block logs on disk."""
    tasks, plan, answers, score8 = ctx['tasks'], ctx['plan'], ctx['answers'], ctx['score8']
    blob = b''.join(pack(r[3]) for r in receipts)
    d = run_dir / 'score8'
    res = score8_dir(d, score8, tasks, plan, answers, blob, log_dir=run_dir)  # live run: stream.json registered
    base = score8_dir(run_dir / 'score8_without_stream', score8, tasks, plan, answers, blob)
    reg = json.loads((d / 'registered.json').read_bytes()) if (d / 'registered.json').exists() else {}
    recon = reconcile((d / 'plan.json').read_bytes(), reg.get('plan_sha256'), (d / 'holder.json').read_bytes(),
                      run_dir, (d / 'receipts.jsonl').read_bytes())
    (run_dir / 'reconcile.json').write_bytes(pack(recon))
    summary = summarize_score(res, base, recon) if 'tasks' in recon else dict(res, report=None)
    batch_rows = {(r['session'], r['task'], r['window']): r for r in json.loads(answers)['rows']}
    rows_matched = sums_matched = 0
    for _, b, n, rec in receipts:
        ref = batch_rows[rec['session'], rec['task'], rec['window']]
        rows_matched += int(rec['row_sha256'] == sha(pack(ref)))
        for m in MODELS:
            sums_matched += int(rec['fingerprints'][m] == sha(pack(dict(
                session=ref['session'], task=ref['task'], window=ref['window'], selection=MODELS[m],
                answer=ref['answers'][m]))))
    exch = [ex['after_ns'] - ex['t_send_ns'] for log in logs.values() for ex in log['observed']['exchanges']
            if ex['reply_b64'] is not None]
    err = [r[3]['after_ns'] - r[3]['before_ns'] + r[3]['resolution_ns'] for r in receipts]
    lag = [r[3]['after_ns'] - r[3]['window'] * CUT for r in receipts]
    blocks = {b: dict(broken=log['harness']['broken'], exception=log['harness']['exception'],
                      nondelivery=sorted({x['reason'] for x in log['harness']['nondelivery']}),
                      nondelivery_windows=len(log['harness']['nondelivery']),
                      returncode=log['observed']['returncode'])
              for b, log in sorted(logs.items())}
    names = [t['name'] for t in tasks]
    return dict(scenario=name, note=note,
                interrupt=None if not interrupt else dict(mode=interrupt[0], block=interrupt[3],
                                                          task_index=names.index(interrupt[1]) + 1,
                                                          before_window=interrupt[2]),
                windows_planned=sum(t['windows'] for t in tasks), receipts=len(receipts),
                receipt_check=rcheck, row_sums_matched=rows_matched, model_sums_matched=sums_matched,
                harness_blocks=blocks, reconciliation=dict(
                    verdict=recon['verdict'],
                    blocks=[{k: v for k, v in b.items() if k != 'stderr_tail'} for b in recon.get('blocks', [])],
                    tasks=[{k: v for k, v in t.items() if k not in ('session', 'task')}
                           for t in recon.get('tasks', [])]),
                score8=summary, exchange_ns=stats(exch), error_ns=stats(err), lag_after_cut_ns=stats(lag),
                wall_s=round(time.perf_counter() - t_start, 3))


def live_scenario(name, out_dir, ctx, interrupt=None, commands=None, note=None):
    t_start = time.perf_counter()
    run_dir = out_dir / name
    run_dir.mkdir()
    logs = run_live(run_dir, ctx['live'], ctx['tasks'], ctx['schedule'], interrupt, commands)
    receipts, rcheck = make_receipts(run_dir, ctx['analysis'], logs, ctx['schedule'])
    return finish(name, run_dir, ctx, logs, receipts, rcheck, t_start, interrupt, note), (logs, receipts, rcheck)


def derived_scenario(name, out_dir, ctx, base, drop=None, damage=False, note=None):
    """Same stream as base (block logs copied), receipts changed: drop = (task_name, window) or damage first."""
    t_start = time.perf_counter()
    logs, receipts, rcheck = base
    run_dir = out_dir / name
    run_dir.mkdir()
    for b in logs:
        shutil.copyfile(out_dir / 'complete' / ('block_%s.json' % b), run_dir / ('block_%s.json' % b))
    new = []
    for x in receipts:
        if drop and (x[2], x[3]['window']) == drop:
            continue
        new.append(x)
    if damage:
        first = json.loads(pack(new[0][3]))
        first['fingerprints']['ordered'] = '0' * 64
        new[0] = new[0][:3] + (first,)
    return finish(name, run_dir, ctx, logs, new, rcheck, t_start, note=note)


def main(src, score8_path, out_dir, variant):
    p = paths(src)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True)
    raw = Path(score8_path).read_bytes()
    score8 = out_dir / 'score8_branch_snapshot.py'
    score8.write_bytes(raw)
    tasks, schedule, observations, plan = build_plan(variant)
    (out_dir / 'plan.json').write_bytes(plan)
    (out_dir / 'observations.jsonl').write_bytes(observations)
    r = subprocess.run([PY, '-I', '-B', str(HELPER), str(p['lab']), str(out_dir / 'plan.json'),
                        str(out_dir / 'observations.jsonl'), str(out_dir / 'answers.json')],
                       capture_output=True, timeout=300)
    assert r.returncode == 0, r.stderr.decode()[-2000:]
    answers = (out_dir / 'answers.json').read_bytes()
    ctx = dict(tasks=tasks, schedule=schedule, plan=plan, answers=answers, score8=score8, live=p['live'],
               analysis=p['analysis'])
    bt = p['lab'] / 'phase_replay' / 'blind_timing.py'
    refs = dict(
        live92_receipt='live92.py:%d-%d' % (line_of(p['live'], 'def receipt('), line_of(p['live'], 'fingerprints={name: fingerprint(row, name)')),
        fingerprint='blind_timing.py:%d-%d' % (line_of(bt, 'def fingerprint('), line_of(bt, 'def fingerprint(') + 2),
        fingerprint_formula="digest(pack(dict(session=row['session'], task=row['task'], window=row['window'], "
                            "selection=MODELS[name], answer=row['answers'][name])))",
        validated='blind_timing.py:%d' % line_of(bt, 'def validated('),
        score8_affected='score8.py:%s' % line_of(score8, "X['affected'][m][q] |= bad.get("),
        score8_reasons='score8.py:%s' % line_of(score8, "reasons = set(cond_open) | X['affected'][m][q]"),
        score8_no_receipt='score8.py:%s' % line_of(score8, "'receipt_mismatch' if (s, k, m) in bad_model else 'no_receipt'"),
        score8_read_stream='score8.py:%s' % line_of(score8, 'def read_stream('),
        score8_estimator_stopped='score8.py:%s' % line_of(score8, 'def estimator_stopped('),
        score8_stream_lost='score8.py:%s' % line_of(score8, "X['lost'][m][q] += int((s, k) in lost"),
        score8_stream_reason='score8.py:%s' % line_of(score8, "reasons.add('stream_incomplete')"),
        score8_stream_block='score8.py:%s' % line_of(score8, 'def stream_block('))
    result = dict(variant=variant, synthetic=True,
                  clock=dict(function='time.perf_counter_ns', implementation=CLOCK_INFO.implementation,
                             monotonic=CLOCK_INFO.monotonic, resolution_ns=RES),
                  python=sys.version.split()[0], live92_sha256=sha(p['live'].read_bytes()),
                  score8_branch=dict(path=Path(score8_path).name, sha256=sha(raw)), code_references=refs,
                  plan=dict(blocks=len(BLOCKS), tasks=len(tasks), windows=sum(t['windows'] for t in tasks),
                            windows_per_task=[t['windows'] for t in tasks]),
                  plan_sha256=sha(plan), observations_sha256=sha(observations), answers_sha256=sha(answers),
                  scenarios=[])
    first, base = live_scenario('complete', out_dir, ctx)
    result['scenarios'].append(first)
    result['scenarios'].append(derived_scenario('negative_control', out_dir, ctx, base, damage=True,
                                                note='complete stream, first receipt: ordered fingerprint replaced'))
    result['scenarios'].append(derived_scenario('receipt_dropped_t3_w3', out_dir, ctx, base, drop=('t3', 3),
                                                note='complete stream, receipt of task 3 window 3 left out'))
    for k in (3, 6, 8, 10):
        for mode in ('kill', 'close'):
            res, _ = live_scenario('cut_%s_t3_w%d' % (mode, k), out_dir, ctx, interrupt=(mode, 't3', k, 'blk2'))
            result['scenarios'].append(res)
    t3 = next(t for t in tasks if t['name'] == 't3')
    stub_cmd = [PY, '-I', '-B', str(STUB), str(p['live']), t3['task'], '3']
    res, _ = live_scenario('stub_partial_t3_w3', out_dir, ctx, commands={'blk2': stub_cmd},
                           note='block 2 process is the stub: it relays live92 and dies inside the reply line of '
                                'task 3 window 3 (half the line, no LF, exit code 3)')
    result['scenarios'].append(res)
    (out_dir / 'harness_result.json').write_bytes(pack(result))
    return result


if __name__ == '__main__':
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    res = main(*sys.argv[1:5])
    print(json.dumps([(s['scenario'], s['receipts'], s['reconciliation']['verdict']) for s in res['scenarios']]))
