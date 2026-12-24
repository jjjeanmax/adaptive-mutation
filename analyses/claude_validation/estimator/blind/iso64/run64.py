"""Run the neutral histories of gen64 through live92.py --stream (1009228) and live96.py (91126bb9).

Run: python -I -B run64.py OUT_DIR [--paced-case N] [--jobs J]
OUT_DIR gets runs/<estimator>/case<i>/<run>.json and runs/index.json. Existing run files are not overwritten.

One process per block (= per run): a run is one session with either both tasks interleaved in one stream in a given
arrival order, or one task alone ('separate'). Codex code runs only as a subprocess under python -I -B from the
private copies (copy/ for 1009228, copy96/ for 91126bb9). Requests carry pseudonyms and events only (live96 also
its tick and the protocol flag final). One line in flight: the next line is written after the reply to the previous
one is read (as live61 and interleave96.py do). Paced runs wait for the due time of every unit on
time.perf_counter_ns (window 200 ms for live92, tick 50 ms for live96) before writing it; unpaced runs write at once.
Neither estimator reads a clock in its decision (live92 Block.answer, live96 Stream.update passes receipt = cut), so
pacing changes only the wall time; the paced runs check that.

Control (live92 only, case 0): stub_merged.py runs the real live92 Block of the private copy but merges all tasks of
a session into one scope (a deliberately non-isolated estimator). Its interleaved runs must differ from its separate
runs; this shows that the comparison can see a dependence between task histories.
Synthetic check of the independence of task histories, never of phase accuracy.
"""
import base64
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gen64  # noqa: E402

PY = sys.executable
LIVE92 = HERE / 'copy' / 'copy1009228' / 'analyses' / 'article_chain_20261221' / 'live92.py'
LIVE96 = HERE / 'copy96' / 'copy91126bb9' / 'analyses' / 'article_chain_20261221' / 'live96.py'
STUB = HERE / 'stub_merged.py'
PIN = '166e1946014adf3f954ed8a945e6a046a5f76147bd3e80543157ed8d0041d488'
REPLY_TIMEOUT_S = 60.0
STOP_WAIT_S = 30.0


def pack(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                       separators=(',', ':')) + '\n').encode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Proc:
    def __init__(self, cmd):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.q = queue.Queue()
        self.err = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._err, daemon=True).start()

    def _read(self):
        try:
            for line in iter(self.p.stdout.readline, b''):
                self.q.put(line)
        except (OSError, ValueError):
            pass
        self.q.put(None)

    def _err(self):
        try:
            self.err.append(self.p.stderr.read())
        except (OSError, ValueError):
            pass

    def get(self):
        try:
            return self.q.get(timeout=REPLY_TIMEOUT_S)
        except queue.Empty:
            return 'timeout'

    def stop(self):
        killed = False
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            rc = self.p.wait(timeout=STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            self.p.kill()
            killed = True
            rc = self.p.wait(timeout=30)
        time.sleep(0.05)
        rest = []
        while True:
            try:
                x = self.q.get_nowait()
            except queue.Empty:
                break
            if x is not None:
                rest.append(x)
        return rc, killed, b''.join(rest), b''.join(self.err)


def unit_of(row):
    return row['window'] if 'window' in row else row['tick']


def run_block(estimator, rows, origins=None):
    """rows: requests in arrival order. origins: {task: origin offset ns} for paced runs, else None."""
    cmd = dict(live92=[PY, '-I', '-B', str(LIVE92), '--stream'], live96=[PY, '-I', '-B', str(LIVE96)],
               stub=[PY, '-I', '-B', str(STUB), str(LIVE92)])[estimator]
    proc = Proc(cmd)
    log = dict(estimator=estimator, command=[Path(c).name for c in cmd[3:4]], ready=None, replies=[],
               problems=[], paced=origins is not None)
    t_start = time.perf_counter_ns()
    try:
        if estimator in ('live92', 'stub'):
            first = proc.get()
            log['ready'] = first == pack({'ready': PIN})
            if not log['ready']:
                log['problems'].append('no_ready_line')
                return log
        t0 = time.perf_counter_ns() + 50 * gen64.MS
        for row in rows:
            if origins is not None:
                due = t0 + origins[row['task']] + gen64.unit_end_ns('live92' if estimator != 'live96' else 'live96',
                                                                    unit_of(row))
                while (rest := due - time.perf_counter_ns()) > 0:
                    time.sleep(rest / 1e9)
            proc.p.stdin.write(pack(row))
            proc.p.stdin.flush()
            reply = proc.get()
            if reply is None or reply == 'timeout':
                log['problems'].append('%s at %s/%s' % ('eof' if reply is None else 'timeout', row['task'][:6],
                                                         unit_of(row)))
                log['replies'].append(None)
                break
            log['replies'].append(reply.decode('ascii', errors='replace'))
    finally:
        rc, killed, trailing, err = proc.stop()
        log.update(returncode=rc, killed_at_stop=killed, trailing_stdout=len(trailing),
                   stderr_tail=err[-300:].decode(errors='replace'),
                   wall_ms=round((time.perf_counter_ns() - t_start) / 1e6, 1))
    log['requests_sha256'] = sha(b''.join(pack(r) for r in rows))
    log['n_requests'] = len(rows)
    return log


def task_rows(estimator, session, key, hist):
    return (gen64.rows92 if estimator in ('live92', 'stub') else gen64.rows96)(session, key, hist)


def plan_runs(plan, estimators, paced_case=None, control_case=0):
    """List of run descriptions: (estimator, case, name, variant, order, tasks[(key, hist)], paced)."""
    out = []
    for case in plan['cases']:
        c = case['case']
        for est in estimators:
            for key, hname in ((case['key_a'], 'a'), (case['key_b'], 'b'), (case['key_b'], 'a'),
                               (case['key_a'], 'b')):
                out.append((est, c, 'sep_%s_%s' % (hname, 'kA' if key == case['key_a'] else 'kB'), 'separate',
                            None, [(key, hname)], False))
            for v in ('V1', 'V2', 'V3'):
                for o in gen64.ORDERS:
                    out.append((est, c, '%s_%s' % (v, o), v, o, gen64.variant_tasks(case, v), False))
            if paced_case == c:
                for key, hname in ((case['key_a'], 'a'), (case['key_b'], 'b')):
                    out.append((est, c, 'paced_sep_%s' % hname, 'separate', None, [(key, hname)], True))
                for o in ('offset15', 'time_end'):
                    out.append((est, c, 'paced_V1_%s' % o, 'V1', o, gen64.variant_tasks(case, 'V1'), True))
        if control_case == c:
            for key, hname in ((case['key_a'], 'a'), (case['key_b'], 'b'), (case['key_b'], 'a'),
                               (case['key_a'], 'b')):
                out.append(('stub', c, 'sep_%s_%s' % (hname, 'kA' if key == case['key_a'] else 'kB'), 'separate',
                            None, [(key, hname)], False))
            for v in ('V1', 'V3'):
                for o in ('alt_ab', 'block_ab', 'time_end'):
                    out.append(('stub', c, '%s_%s' % (v, o), v, o, gen64.variant_tasks(case, v), False))
    return out


def execute(desc, plan, out_dir):
    est, c, name, variant, order, tasks, paced = desc
    dest = out_dir / 'runs' / est / ('case%d' % c) / (name + '.json')
    if dest.exists():
        return dest, 'exists'
    case = plan['cases'][c]
    per_task = [task_rows(est, case['session'], key, case['hist'][h]) for key, h in tasks]
    if len(per_task) == 1:
        rows = per_task[0]
        arrival = [0] * len(rows)
    else:
        unit_est = 'live96' if est == 'live96' else 'live92'
        arrival = gen64.orders((len(per_task[0]), len(per_task[1])), order if order in gen64.ORDERS else 'alt_ab',
                               unit_est, seed=c)
        rows = gen64.interleave(per_task[0], per_task[1], arrival)
    origins = None
    if paced:
        if len(tasks) == 1:
            origins = {tasks[0][0]: 0}
        else:
            unit_est = 'live96' if est == 'live96' else 'live92'
            first = 1 if unit_est == 'live92' else 4
            ends = [gen64.unit_end_ns(unit_est, first + len(p) - 1) for p in per_task]
            if order == 'time_end':
                o = [0, ends[0] - ends[1] + 15 * gen64.MS]
                s = min(o)
                o = [x - s for x in o]
            else:   # offset15: B opened 15 ms after A
                o = [0, 15 * gen64.MS]
            origins = {tasks[0][0]: o[0], tasks[1][0]: o[1]}
            due = sorted((origins[r['task']] + gen64.unit_end_ns(unit_est, unit_of(r)), i) for i, r in enumerate(rows))
            rows = [rows[i] for _, i in due]     # paced arrival follows the due times
            arrival = [[t[0] for t in tasks].index(r['task']) for r in rows]
    log = run_block(est, rows, origins)
    log.update(case=c, name=name, variant=variant, order=order, tasks=[dict(key=k, history=h) for k, h in tasks],
               arrival=arrival, sent=[[r['task'], unit_of(r)] for r in rows])
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open('xb') as f:
        f.write((json.dumps(log, sort_keys=True, indent=0) + '\n').encode())
    return dest, 'rc=%s problems=%s wall=%sms' % (log['returncode'], log['problems'], log['wall_ms'])


def main(out_dir, paced_case=None, jobs=4, estimators=('live92', 'live96')):
    out_dir = Path(out_dir)
    plan = gen64.plan()
    pbytes = (json.dumps(plan, sort_keys=True, indent=1) + '\n').encode()
    pp = out_dir / 'plan64.json'
    if pp.exists():
        assert pp.read_bytes() == pbytes, 'plan changed'
    else:
        pp.write_bytes(pbytes)
    runs = plan_runs(plan, estimators, paced_case)
    t = time.perf_counter()
    done = []
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        for dest, status in ex.map(lambda d: execute(d, plan, out_dir), runs):
            done.append([str(dest.relative_to(out_dir)).replace('\\', '/'), status])
            print(done[-1], flush=True)
    idx = dict(version='iso64-runs/1', plan_sha256=sha(pbytes), python=sys.version.split()[0],
               live92_sha256=sha(LIVE92.read_bytes()), live96_sha256=sha(LIVE96.read_bytes()),
               stub_sha256=sha(STUB.read_bytes()), runs=done, wall_s=round(time.perf_counter() - t, 1),
               jobs=jobs, paced_case=paced_case)
    (out_dir / 'runs' / 'index.json').write_bytes((json.dumps(idx, sort_keys=True, indent=1) + '\n').encode())


if __name__ == '__main__':
    args = sys.argv[1:]
    paced = int(args[args.index('--paced-case') + 1]) if '--paced-case' in args else None
    jobs = int(args[args.index('--jobs') + 1]) if '--jobs' in args else 4
    main(args[0], paced, jobs)
