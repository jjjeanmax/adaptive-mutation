"""Bridge to the estimator of Codex for stage 2 of pilot 76 (Codex message 78; PILOT132.md and pilot132.py of main
470724aa, SHA-256 of the LF bytes 1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c).

    python -X utf8 -B estimator_v38.py check --frozen-root MAIN --pilot132 FILE --python PY [--out RESULT.json]
        builds a copy in a new temporary directory (the 71 files of the closure of live96.py, manifest76_live96.txt,
        each with its SHA-256 of freeze76.json, and pilot132.py with the pinned SHA-256), records the interpreter and
        its packages, runs pilot132.py once in the copy on a synthetic block under an audit hook (no write, no
        process, no socket) and compares the files it opened with the copy; the copy is removed afterwards
    python -X utf8 -B estimator_v38.py estimate --copy DIR --python PY < INPUT.json
        one estimation of one block (one process) for a synthetic input {"until_ns", "elapsed_ns", "tasks": [{"ref",
        "registration"}, ...]}; the labels at use are printed; without elapsed_ns every label is 'нет'
        (elapsed_unknown)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  This module imports only the standard
library; the estimator (live96.py with numpy and scikit-learn) runs only in a separate process with its own
interpreter (python -I -B pilot132.py, one process per block: start, the ready line, one input line, one reply, end).
Use of the estimate is allowed only in this educational comparison on one computer (Codex message 78); it is not a
label of a real service.

One block, two steps (PILOT132.md, items 1, 2 and 6):
  prepare  the process is started and its ready line awaited before the clocks of the load of the block start (the
           coordinator asks the controller for it before block_start and background_go; Bridge.prepare), one process
           per block; the copy is verified first
  ask      after observe: one input line, one reply line; the labels are taken at once by at_use with the age source
           elapsed_ns_of() of the caller - the time from the sending of observe to the use, on the caller's clock (the
           controller's perf_counter); it is required: without it (None, not an int >= 0) every label is 'нет' with
           the reason elapsed_unknown.  The end of the process is awaited only after the decision (finish): its exit
           (about 145 ms with numpy and scikit-learn on this host) is not part of the age or of the delay D.
estimate_block runs both steps at once (tests and the command line).

Input of the estimator (PILOT132.md, items 2-4; Codex message 78: only reliably registered sizes and moments of the
incoming lines of the task itself, without role, name of the command or reference; the label is never restored from
the schedule).  make_input builds exactly {"session", "until_ns", "tasks": [{"task", "complete", "events":
[{"occurred_ns", "received_ns", "bytes"}]}] x 2} with fresh random aliases (16 lowercase hex characters, a subset of
[a-z0-9]{12,64}) for the session and the two tasks of the block; nothing else of the record (role, template, command,
part number, status, outcome, forecast, mode, reference) enters it.  A registration is {"complete": bool, "lines":
[{occurred_ns, received_ns, bytes}], "reason"}: moments in ns from the block start signal (clock_start) on the
recipient's perf_counter, bytes of the line including its LF; a registration whose lines are not consistent (ints, 0 <=
occurred <= received < until, received not decreasing, bytes > 0) is passed as complete false with no line and its
reason.  registration_of_task reads it from one task of the snapshot of recipient_v38 (or of a package built from it):
lines (bytes, occurred_ns, received_ns of every line record of the task), lines_complete and lines_reason; until_ns is
line_clock.until_ns of the observe.  Nothing else of the task enters: its seq numbers, records, ticks, part numbers,
statuses and payload sizes are never used, a size is never computed from payload_bytes or from the protocol, a moment
never from the tick of a template.

Output (per task, by the caller's reference): label active | quiet | None (the label 'нет'), its reason, the age bound,
and the phase input of decide ('active', 'quiet' or None; phase_rule with None gives no_change).  The label and the
phase are taken only from the result of pilot132.at_use(snapshot, reply, elapsed_ns) of the verified copy (Codex's rule
of age, 250 ms, and of consistency), loaded from its file by path in this process (pilot132 imports only pathlib, re
and sys at import), never from the reply itself.  Absence (no prepared process, no ready line, an ended process, no
reply), overdue (no ready line or reply within the time limit; at_use: expired) and ambiguity (a reply whose session,
snapshot moment or tasks do not match the input one to one, a reply of reason invalid_record, at_use refusing the
reply) give the label 'нет' for the tasks concerned with the reason; every case stays in the denominator (the caller
counts it).

The process of the estimator gets the environment of the caller without PYTHON* and STAND_* variables and a working
directory of its own (a new temporary directory, removed after the process): without the variable SystemDrive a
library of Windows writes a directory '%SystemDrive%' into the working directory (seen in a test run; native code, not
seen by the audit hook).  The copy is checked before every use (verify_copy).  The controller of stage 2
(controller_v38) holds one Bridge.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PILOT = HERE.parent / "pilot76"
FREEZE = PILOT / "freeze76.json"
MANIFEST = PILOT / "manifest76_live96.txt"
PILOT132 = "analyses/article_chain_20261221/pilot132.py"
PILOT132_SHA256 = "1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c"
PILOT132_REVISION = "470724aa (main)"
LIVE96 = "analyses/article_chain_20261221/live96.py"
FROZEN_REV = "5c6c7516"
STEP_NS = 50_000_000                      # pilot132.STEP
REQUEST_NS = 4 * STEP_NS                  # pilot132.REQUEST: the grid of the planned requests, 200 ms
DUE_NS = 250_000_000                      # pilot132.DUE: a label at an age of 250 ms or more is not valid
UNTIL_MAX_NS = 3_000_000_000
READY_TIMEOUT_S = 120.0
REPLY_TIMEOUT_S = 10.0
EXIT_TIMEOUT_S = 10.0
LABELS = ("active", "quiet")
NO_REGISTRATION = "line registration absent from the snapshot"
PACKAGES = ("numpy", "scipy", "sklearn", "joblib", "threadpoolctl")
_ALIAS = re.compile(r"[a-z0-9]{12,64}")
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"


class Refused(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


def lf_sha256(data: bytes) -> str:
    """SHA-256 of the LF bytes (PILOT132.md, item 1)."""
    return sha(data.replace(b"\r\n", b"\n"))


# ------------------------------------------------------------------ the frozen files

def frozen_closure() -> list[tuple[str, str]]:
    """(sha256, path) of the closure of live96.py: manifest76_live96.txt, every line an entry of freeze76.json (main,
    5c6c7516, group closure76) with the same SHA-256 (otherwise Refused)."""
    entries = {e["path"]: e for e in json.loads(FREEZE.read_text(encoding="utf-8"))["entries"]
               if e["source"] == "main" and e["rev"] == FROZEN_REV and e["group"] == "closure76"}
    lines = [x.split("  ", 1) for x in MANIFEST.read_text(encoding="utf-8").splitlines() if x.strip()]
    for s, p in lines:
        if entries.get(p, {}).get("sha256") != s:
            raise Refused(f"{p}: manifest76_live96.txt and freeze76.json disagree")
    if LIVE96 not in {p for _, p in lines}:
        raise Refused("live96.py is not in the manifest")
    return [(s, p) for s, p in lines]


def check_tree(root: Path, pilot132: Path | None = None) -> dict:
    """Every frozen file of the closure at its path under root with its SHA-256; pilot132.py (if given) with the pinned
    SHA-256 of its LF bytes.  Nothing is guessed: a difference is listed."""
    root = Path(root)
    out = {"files": 0, "same": 0, "missing": [], "differing": []}
    for s, p in frozen_closure():
        out["files"] += 1
        f = root / p
        if not f.is_file():
            out["missing"].append(p)
        elif sha(f.read_bytes()) != s:
            out["differing"].append({"path": p, "sha256": sha(f.read_bytes()), "frozen_sha256": s})
        else:
            out["same"] += 1
    if pilot132 is not None:
        if not Path(pilot132).is_file():
            out["pilot132"] = {"lf_sha256": None, "pinned": PILOT132_SHA256, "equal": False, "missing": True}
        else:
            data = Path(pilot132).read_bytes()
            out["pilot132"] = {"lf_sha256": lf_sha256(data), "pinned": PILOT132_SHA256,
                               "equal": lf_sha256(data) == PILOT132_SHA256, "bytes_are_lf": b"\r\n" not in data}
    out["ok"] = not out["missing"] and not out["differing"] and (pilot132 is None or out["pilot132"]["equal"])
    return out


def prepare_copy(frozen_root: Path, pilot132: Path, dest: Path) -> dict:
    """A separate copy (PILOT132.md, item 1): the frozen closure of live96.py from frozen_root and pilot132.py, each
    verified; dest must not exist.  Returns the manifest of the copy."""
    dest = Path(dest)
    if dest.exists():
        raise Refused("the directory of the copy exists")
    files = []
    for s, p in frozen_closure():
        data = (Path(frozen_root) / p).read_bytes()
        if sha(data) != s:
            raise Refused(f"{p}: SHA-256 differs from freeze76.json")
        files.append((p, data))
    pdata = Path(pilot132).read_bytes().replace(b"\r\n", b"\n")
    if sha(pdata) != PILOT132_SHA256:
        raise Refused("pilot132.py: SHA-256 of the LF bytes differs from the pinned sum")
    files.append((PILOT132, pdata))
    dest.mkdir(parents=True)
    for p, data in files:
        f = dest / p
        f.parent.mkdir(parents=True, exist_ok=True)
        with open(f, "xb") as fh:
            fh.write(data)
    manifest = {p: sha(d) for p, d in files}
    return {"files": manifest, "program": PILOT132, "program_sha256": PILOT132_SHA256,
            "manifest_sha256": sha("".join(f"{s}  {p}\n" for p, s in sorted(manifest.items())).encode("utf-8"))}


def verify_copy(copy_dir: Path) -> dict:
    """The copy holds exactly the frozen closure and pilot132.py with their sums (before every use)."""
    copy_dir = Path(copy_dir)
    want = {p: s for s, p in frozen_closure()}
    want[PILOT132] = PILOT132_SHA256
    have = {f.relative_to(copy_dir).as_posix(): sha(f.read_bytes()) for f in copy_dir.rglob("*") if f.is_file()}
    return {"ok": have == want, "missing": sorted(set(want) - set(have)), "extra": sorted(set(have) - set(want)),
            "differing": sorted(p for p in set(want) & set(have) if want[p] != have[p])}


def child_env() -> dict:
    """The environment of an estimator process: that of this process without PYTHON* and STAND_* variables (-I ignores
    the former anyway).  The variables of the operating system stay: without SystemDrive a library of Windows writes
    a directory '%SystemDrive%' into the working directory of the process (seen in a test run)."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "STAND_"))}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def environment(python: str) -> dict:
    """Version of the interpreter of the estimator and of its packages (the passport of the series)."""
    code = ("import json, platform, sys\nout = {'python': platform.python_version(), "
            "'implementation': sys.implementation.name}\nfor m in %r:\n    try:\n        out[m] = __import__(m)."
            "__version__\n    except Exception as e:\n        out[m] = None\nprint(json.dumps(out, sort_keys=True))\n"
            % (PACKAGES,))
    r = subprocess.run([python, "-I", "-B", "-c", code], capture_output=True, env=child_env(), timeout=120)
    try:
        return json.loads(r.stdout.decode("utf-8").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"error": r.stderr.decode("utf-8", "replace")[-500:]}


_CLOSURE_DRIVER = r'''
import io, json, os, runpy, sys
root, path = sys.argv[1], sys.argv[2]
seen = set()
def hook(ev, args):
    if ev == "open":
        p, mode, flags = args[0], args[1], args[2]
        if isinstance(p, (str, bytes, os.PathLike)):
            p = os.fsdecode(p)
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                raise PermissionError("write refused: " + p)
            if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
                raise PermissionError("write refused: " + p)
            seen.add(os.path.abspath(p))
    elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn") or ev.startswith("socket."):
        raise PermissionError("refused: " + ev)
    elif ev in ("os.mkdir", "os.remove", "os.rename", "shutil.rmtree", "os.rmdir"):
        raise PermissionError("refused: " + ev)
sys.addaudithook(hook)
sys.dont_write_bytecode = True
buf = io.BytesIO()
class _Out:
    buffer = buf
    def write(self, s): buf.write(s.encode("utf-8"))
    def flush(self): pass
real = sys.stdout
sys.stdout = _Out()
sys.argv = [path]
try:
    runpy.run_path(path, run_name="__main__")
finally:
    sys.stdout = real
files = set(seen)
for mod in list(sys.modules.values()):
    f = getattr(mod, "__file__", None)
    if f:
        files.add(os.path.abspath(f))
r = os.path.normcase(os.path.abspath(root))
print(json.dumps({"output": buf.getvalue().decode("utf-8"),
                  "files": sorted(f for f in files if os.path.normcase(f).startswith(r) and os.path.isfile(f))}))
'''


def closure_of_copy(copy_dir: Path, python: str, line: bytes) -> dict:
    """pilot132.py run once in the copy on one input line under the audit hook of closure76 (no write, no process,
    no socket): the files under the copy it opened, against the frozen closure and pilot132.py."""
    copy_dir = Path(copy_dir).resolve()
    work = tempfile.mkdtemp(prefix="estimator_v38_work_")
    try:
        r = subprocess.run([python, "-I", "-B", "-c", _CLOSURE_DRIVER, str(copy_dir), str(copy_dir / PILOT132)],
                           input=line, capture_output=True, env=child_env(), cwd=work, timeout=600)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if r.returncode != 0:
        return {"ok": False, "error": r.stderr.decode("utf-8", "replace")[-1500:].replace(str(copy_dir), "<copy>")}
    res = json.loads(r.stdout.decode("utf-8").strip().splitlines()[-1])
    opened = sorted(Path(f).resolve().relative_to(copy_dir).as_posix() for f in res["files"])
    frozen = {p for _, p in frozen_closure()}
    outside = [p for p in opened if p not in frozen and p != PILOT132]
    return {"ok": not outside, "opened": len(opened), "opened_outside_the_frozen_closure": outside,
            "frozen_not_opened": sorted(frozen - set(opened)), "program_opened": PILOT132 in opened,
            "output": res["output"]}


# ------------------------------------------------------------------ the input

def alias() -> str:
    return secrets.token_hex(8)


def clean_registration(reg, until_ns: int) -> dict:
    """The registration as passed: complete only if every line is consistent (see the module docstring)."""
    if not isinstance(reg, dict) or reg.get("complete") is not True:
        return {"complete": False, "events": [], "reason": (reg or {}).get("reason") if isinstance(reg, dict)
                else "no registration"}
    lines = reg.get("lines")
    last = 0
    ok = isinstance(lines, list)
    for x in lines if ok else []:
        if (not isinstance(x, dict) or set(x) != {"occurred_ns", "received_ns", "bytes"}
                or not all(type(v) is int for v in x.values())):
            ok = False
            break
        if not (0 <= x["occurred_ns"] <= x["received_ns"] < until_ns and last <= x["received_ns"] and x["bytes"] > 0):
            ok = False
            break
        last = x["received_ns"]
    if not ok:
        return {"complete": False, "events": [], "reason": "registration_inconsistent"}
    return {"complete": True, "events": [{k: x[k] for k in ("occurred_ns", "received_ns", "bytes")} for x in lines],
            "reason": None}


def make_input(until_ns: int, tasks: list) -> tuple[dict, dict, dict]:
    """(input of pilot132, alias -> reference of the caller, reference -> reason of an incomplete registration).
    tasks: exactly two {"ref", "registration"}."""
    if type(until_ns) is not int or not REQUEST_NS <= until_ns <= UNTIL_MAX_NS:
        raise Refused("the snapshot lies outside 200..3000 ms from the block start signal")
    if type(tasks) is not list or len(tasks) != 2 or tasks[0].get("ref") == tasks[1].get("ref"):
        raise Refused("exactly two tasks with different references")
    names = set()
    while len(names) < 3:
        names.add(alias())
    session, a1, a2 = sorted(names)
    rows, refs, reasons = [], {}, {}
    for a, t in zip((a1, a2), tasks):
        c = clean_registration(t.get("registration"), until_ns)
        rows.append({"task": a, "complete": c["complete"], "events": c["events"]})
        refs[a] = t["ref"]
        if not c["complete"]:
            reasons[t["ref"]] = c["reason"]
    return {"session": session, "until_ns": until_ns, "tasks": rows}, refs, reasons


def input_line(block: dict) -> bytes:
    return (json.dumps(block, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def registration_of_task(task) -> dict:
    """The registration of one task of the snapshot of recipient_v38 (or of a package built from it): only lines
    (bytes, occurred_ns, received_ns), lines_complete and lines_reason are read (module docstring)."""
    if not isinstance(task, dict) or task.get("lines_complete") is not True or not isinstance(task.get("lines"), list):
        reason = task.get("lines_reason") if isinstance(task, dict) else None
        return {"complete": False, "lines": [], "reason": reason or NO_REGISTRATION}
    lines = []
    for x in task["lines"]:
        if not isinstance(x, dict):
            return {"complete": False, "lines": [], "reason": "registration_inconsistent"}
        lines.append({"occurred_ns": x.get("occurred_ns"), "received_ns": x.get("received_ns"),
                      "bytes": x.get("bytes")})
    return {"complete": True, "lines": lines, "reason": None}


def until_of(observe) -> int | None:
    """until_ns of the line clock of an observe reply or of the observe part of a package (None without a clock)."""
    lc = observe.get("line_clock") if isinstance(observe, dict) else None
    return lc.get("until_ns") if isinstance(lc, dict) and type(lc.get("until_ns")) is int else None


# ------------------------------------------------------------------ one process per block

class EstimatorProcess:
    """One process python -I -B PROGRAM: start() waits for the ready line, send() writes one input line and reads one
    reply line (stdin is closed after the line, so the process ends by itself), finish() waits for the end of the
    process (and kills it after EXIT_TIMEOUT_S), close() kills it at once.  Every process ends."""

    def __init__(self, python: str, program: Path):
        self.cmd = [python, "-I", "-B", str(program)]
        self.work = tempfile.mkdtemp(prefix="estimator_v38_work_")     # the working directory of the process only
        self.p = None
        self.lines = queue.Queue()
        self.stderr = b""
        self.killed = False

    def _read(self):
        try:
            for line in iter(self.p.stdout.readline, b""):
                self.lines.put(line)
        except (OSError, ValueError):          # the pipe was closed by close() after a kill
            pass
        finally:
            self.lines.put(None)

    def _drain_err(self):
        try:
            self.stderr = self.p.stderr.read()
        except (OSError, ValueError):
            pass

    def start(self, ready_timeout_s: float = READY_TIMEOUT_S) -> dict:
        t0 = time.perf_counter_ns()
        try:
            self.p = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      cwd=self.work, env=child_env())
        except OSError as exc:
            return {"status": "not_started", "reason": f"estimator_not_started ({type(exc).__name__})"}
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._drain_err, daemon=True).start()
        try:
            line = self.lines.get(timeout=ready_timeout_s)
        except queue.Empty:
            self.close()
            return {"status": "no_ready", "reason": "estimator_not_ready_in_time",
                    "elapsed_ns": time.perf_counter_ns() - t0}
        try:
            ok = line is not None and json.loads(line.decode("utf-8")) == {"ready": True}
        except (ValueError, UnicodeDecodeError):
            ok = False
        if not ok:
            self.close()
            return {"status": "no_ready", "reason": "estimator_ended_or_bad_ready_line",
                    "elapsed_ns": time.perf_counter_ns() - t0}
        return {"status": "ready", "elapsed_ns": time.perf_counter_ns() - t0}

    def send(self, line: bytes, reply_timeout_s: float = REPLY_TIMEOUT_S) -> dict:
        """One input line, one reply line; the end of the process is not awaited here (finish)."""
        t0 = time.perf_counter_ns()
        try:
            self.p.stdin.write(line)
            self.p.stdin.flush()
            self.p.stdin.close()
        except (OSError, ValueError):
            self.close()
            return {"status": "no_reply", "reason": "estimator_ended_before_the_input", "reply": None}
        try:
            got = self.lines.get(timeout=reply_timeout_s)
        except queue.Empty:
            self.close()
            return {"status": "timeout", "reason": "estimator_reply_overdue", "reply": None,
                    "elapsed_ns": time.perf_counter_ns() - t0}
        elapsed = time.perf_counter_ns() - t0
        if got is None:
            return {"status": "no_reply", "reason": "estimator_ended_without_a_reply", "reply": None,
                    "elapsed_ns": elapsed}
        try:
            reply = json.loads(got.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {"status": "bad_reply", "reason": "estimator_reply_not_json", "reply": None, "elapsed_ns": elapsed}
        return {"status": "ok", "reply": reply, "reply_sha256": sha(got), "elapsed_ns": elapsed}

    def finish(self, exit_timeout_s: float = EXIT_TIMEOUT_S) -> dict:
        """Wait for the end of the process (kill it after the time limit); the pipes and the working directory are
        released.  {returncode, killed}: killed is true when the process had to be killed (here or earlier).  A
        process that got no input line (no ask) sees the end of its input and ends."""
        if self.p is not None and self.p.poll() is None:
            try:
                if self.p.stdin is not None and not self.p.stdin.closed:
                    self.p.stdin.close()
            except (OSError, ValueError):
                pass
            try:
                self.p.wait(timeout=exit_timeout_s)
            except subprocess.TimeoutExpired:
                pass
        self.close()
        return {"returncode": None if self.p is None else self.p.returncode, "killed": self.killed}

    def close(self):
        if self.p is not None:
            if self.p.poll() is None:
                self.p.kill()
                self.killed = True
            try:
                self.p.wait(timeout=EXIT_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                pass
            for f in (self.p.stdin, self.p.stdout, self.p.stderr):
                try:
                    if f is not None:
                        f.close()
                except (OSError, ValueError):
                    pass
        shutil.rmtree(self.work, ignore_errors=True)


# ------------------------------------------------------------------ the labels at use

def load_at_use(copy_dir: Path):
    """pilot132.at_use of the verified copy, loaded from its file by path (SHA-256 checked again)."""
    f = Path(copy_dir) / PILOT132
    if sha(f.read_bytes()) != PILOT132_SHA256:
        raise Refused("pilot132.py of the copy: SHA-256 differs from the pinned sum")
    spec = importlib.util.spec_from_file_location(f"pilot132_{secrets.token_hex(4)}", f)
    mod = importlib.util.module_from_spec(spec)
    saved = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = saved
    return mod.at_use


def reply_problem(block: dict, reply) -> str | None:
    """None if the reply answers this input one to one (session, until_ns, one row per task alias), else the reason of
    ambiguity."""
    if not isinstance(reply, dict):
        return "reply_not_an_object"
    if reply.get("reason") == "invalid_record":
        return "invalid_record"
    if reply.get("session") != block["session"] or reply.get("until_ns") != block["until_ns"]:
        return "reply_names_another_session_or_snapshot"
    rows = reply.get("tasks")
    if not isinstance(rows, list) or len(rows) != 2:
        return "reply_without_two_tasks"
    names = [r.get("task") if isinstance(r, dict) else None for r in rows]
    if sorted(map(str, names)) != sorted(t["task"] for t in block["tasks"]):
        return "reply_tasks_differ_from_the_input"
    for r in rows:
        if r.get("label") not in (None,) + LABELS or not isinstance(r.get("reason"), str):
            return "reply_label_or_reason_malformed"
    return None


def labels_at_use(block: dict, refs: dict, reply, elapsed_ns: int, at_use, failure: str | None = None,
                  reasons: dict | None = None) -> dict:
    """reference -> {label, reason, age_bound_ns, phase}: the label of a task only through at_use; 'нет' (None)
    otherwise, with the reason."""
    out = {ref: {"label": None, "reason": None, "age_bound_ns": None, "phase": None} for ref in refs.values()}

    def all_none(reason):
        for ref in out:
            out[ref]["reason"] = reason
        return out

    if failure is not None:
        return all_none(failure)
    why = reply_problem(block, reply)
    if why is not None:
        return all_none(why)
    if at_use is None:
        return all_none("at_use_unavailable")
    if type(elapsed_ns) is not int or elapsed_ns < 0:
        return all_none("elapsed_unknown")
    try:
        got = at_use(block, reply, elapsed_ns)
    except (ValueError, TypeError, KeyError):
        return all_none("invalid_reply")
    for a, ref in refs.items():
        g = got.get(a) or {}
        label = g.get("label") if g.get("label") in LABELS else None
        reason = g.get("reason")
        if label is None and reasons and ref in reasons and reason == "missing_source":
            reason = f"missing_source ({reasons[ref]})"
        out[ref] = {"label": label, "reason": reason, "age_bound_ns": g.get("age_bound_ns"), "phase": label}
    return out


def _refs_of(tasks) -> dict:
    return {t.get("ref"): t.get("ref") for t in tasks if isinstance(t, dict)} if isinstance(tasks, list) else {}


def _elapsed(elapsed_ns_of):
    """The age source of the caller, or None when it is not given or not an int >= 0."""
    if elapsed_ns_of is None:
        return None
    try:
        v = elapsed_ns_of()
    except Exception:                       # a failing source is no source
        return None
    return v if type(v) is int and v >= 0 else None


def prepare(copy_dir, python: str, ready_timeout_s: float = READY_TIMEOUT_S, program: Path | None = None):
    """Step 1 of a block (before its clocks start): the copy verified, one process started, its ready line awaited.
    Returns (process or None, record {status, reason, elapsed_ns, program_sha256}); program: a stand-in (tests only)."""
    if program is None:
        check = verify_copy(copy_dir)
        if not check["ok"]:
            return None, {"status": "copy_differs", "reason": "estimator_copy_differs", "elapsed_ns": None,
                          "program_sha256": PILOT132_SHA256, "copy": check}
        program = Path(copy_dir) / PILOT132
    proc = EstimatorProcess(python, program)
    st = proc.start(ready_timeout_s)
    rec = {"status": st["status"], "reason": st.get("reason"), "elapsed_ns": st.get("elapsed_ns"),
           "program_sha256": sha(Path(program).read_bytes())}
    if st["status"] != "ready":
        proc.close()                          # the process ends here (killed when it still runs)
        rec["returncode"] = None if proc.p is None else proc.p.returncode
        return None, rec
    return proc, rec


def ask(proc, until_ns, tasks: list, elapsed_ns_of, at_use, reply_timeout_s: float = REPLY_TIMEOUT_S,
        failure: str | None = None) -> dict:
    """Step 2 of a block (after observe): one input line to the prepared process, one reply line, then at once the
    labels at use with elapsed_ns_of() (required: the age source of the caller, ns from the sending of observe).  The
    process is not awaited here (EstimatorProcess.finish).  failure: the reason why no process is prepared."""
    record = {"program": PILOT132, "program_sha256": PILOT132_SHA256, "one_process": True, "input": None,
              "input_sha256": None, "reply": None, "reply_sha256": None, "elapsed_ns": None}
    try:
        block, refs, reasons = make_input(until_ns, tasks)
    except Refused as exc:
        return {**record, "status": "input_refused", "reason": str(exc),
                "labels": labels_at_use({}, _refs_of(tasks), None, 0, None, f"input_refused: {exc}")}
    line = input_line(block)
    record.update(input=block, input_sha256=sha(line), registrations_incomplete=reasons)
    if proc is None:
        why = failure or "estimator_not_prepared"
        return {**record, "status": "not_prepared", "reason": why,
                "labels": labels_at_use(block, refs, None, 0, at_use, why)}
    ans = proc.send(line, reply_timeout_s)
    record["send"] = {k: v for k, v in ans.items() if k != "reply"}
    if ans["status"] != "ok":
        return {**record, "status": ans["status"], "reason": ans["reason"],
                "labels": labels_at_use(block, refs, None, 0, at_use, ans["reason"])}
    elapsed = _elapsed(elapsed_ns_of)
    labels = labels_at_use(block, refs, ans["reply"], elapsed, at_use, None, reasons)
    return {**record, "status": "ok", "reason": None, "reply": ans["reply"], "reply_sha256": ans["reply_sha256"],
            "elapsed_ns": elapsed, "labels": labels}


def estimate_block(copy_dir: Path, python: str, until_ns: int, tasks: list, elapsed_ns_of,
                   ready_timeout_s: float = READY_TIMEOUT_S, reply_timeout_s: float = REPLY_TIMEOUT_S,
                   program: Path | None = None, at_use=None) -> dict:
    """One block at once: prepare, ask, finish (one process).  elapsed_ns_of is required (the age source of the
    caller: ns from the sending of observe to now on its own clock); None gives 'нет' (elapsed_unknown) for every
    task.  program/at_use: a stand-in program and rule (tests only)."""
    try:
        make_input(until_ns, tasks)
    except Refused as exc:
        return {"program": PILOT132, "program_sha256": PILOT132_SHA256, "one_process": True,
                "status": "input_refused", "reason": str(exc),
                "labels": labels_at_use({}, _refs_of(tasks), None, 0, None, f"input_refused: {exc}")}
    if program is None:
        check = verify_copy(copy_dir)
        if not check["ok"]:
            block, refs, _ = make_input(until_ns, tasks)
            return {"program": PILOT132, "program_sha256": PILOT132_SHA256, "one_process": True,
                    "status": "copy_differs", "copy": check, "reason": "estimator_copy_differs",
                    "labels": labels_at_use(block, refs, None, 0, None, "estimator_copy_differs")}
        at_use = load_at_use(copy_dir)
    proc, prep = prepare(copy_dir, python, ready_timeout_s, program)
    record = ask(proc, until_ns, tasks, elapsed_ns_of, at_use, reply_timeout_s,
                 failure=None if proc is not None else prep["reason"])
    record["start"] = prep
    if proc is None:
        record["status"] = prep["status"]
        record["returncode"] = prep.get("returncode")
        return record
    end = proc.finish()
    record["returncode"] = end["returncode"]
    return record


class Bridge:
    """The bridge of one controller of stage 2: the verified copy of the frozen files and pilot132.py, the interpreter
    of the estimator, the rule of use at_use loaded from the copy; one process per block (prepare before the block's
    clocks, ask after observe, finish after the decision).  program and at_use are stand-ins for tests only."""

    def __init__(self, copy_dir, python: str, program: Path | None = None, at_use=None,
                 ready_timeout_s: float = READY_TIMEOUT_S, reply_timeout_s: float = 1.0):
        self.copy, self.python = (None if copy_dir is None else Path(copy_dir)), python
        self.program, self.ready_timeout_s, self.reply_timeout_s = program, ready_timeout_s, reply_timeout_s
        if program is None:
            check = verify_copy(self.copy)
            if not check["ok"]:
                raise Refused(f"the copy of the estimator differs: {check}")
            self.at_use = load_at_use(self.copy)
            self.program_sha256 = PILOT132_SHA256
        else:
            self.at_use = at_use
            self.program_sha256 = sha(Path(program).read_bytes())
        self.procs: dict = {}
        self.failures: dict = {}
        self.lock = threading.Lock()

    def describe(self) -> dict:
        return {"program": PILOT132 if self.program is None else Path(self.program).name,
                "program_sha256": self.program_sha256, "stand_in": self.program is not None}

    def prepare(self, block: str) -> dict:
        """Step 1 for one block: a process left from another block is ended first."""
        with self.lock:
            left = list(self.procs.items())
            self.procs.clear()
        for _, p in left:
            p.close()
        proc, rec = prepare(self.copy, self.python, self.ready_timeout_s, self.program)
        with self.lock:
            if proc is not None:
                self.procs[block] = proc
                self.failures.pop(block, None)
            else:
                self.failures[block] = rec["reason"]
        return rec

    def ask(self, block: str, until_ns, tasks: list, elapsed_ns_of) -> dict:
        with self.lock:
            proc = self.procs.get(block)
            failure = None if proc is not None else self.failures.get(block, "estimator_not_prepared")
        out = ask(proc, until_ns, tasks, elapsed_ns_of, self.at_use, self.reply_timeout_s, failure)
        out["program_sha256"] = self.program_sha256
        return out

    def finish(self, block: str) -> dict | None:
        with self.lock:
            proc = self.procs.pop(block, None)
        return None if proc is None else proc.finish()

    def close_all(self) -> None:
        with self.lock:
            left = list(self.procs.values())
            self.procs.clear()
        for p in left:
            p.close()


# ------------------------------------------------------------------ command line

SYNTHETIC = {"until_ns": 804_000_000, "tasks": [
    {"ref": "first", "registration": {"complete": True, "lines": [
        {"occurred_ns": t, "received_ns": t, "bytes": 128} for t in (200_000_000, 600_000_000)]}},
    {"ref": "second", "registration": {"complete": True, "lines": [
        {"occurred_ns": t, "received_ns": t, "bytes": 128} for t in (100_000_000, 200_000_000, 600_000_000)]}}]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="estimator_v38")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--frozen-root", required=True)
    c.add_argument("--pilot132", required=True)
    c.add_argument("--python", required=True)
    c.add_argument("--out")
    e = sub.add_parser("estimate")
    e.add_argument("--copy", required=True)
    e.add_argument("--python", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "check":
        td = Path(tempfile.mkdtemp(prefix="estimator_v38_"))
        try:
            res = {"format": "estimator-v38-check", "evidence_kind": EVIDENCE,
                   "program": {"name": "estimator_v38.py", "sha256": program_sha256()},
                   "tree": check_tree(Path(a.frozen_root), Path(a.pilot132)), "environment": environment(a.python)}
            try:
                res["copy"] = prepare_copy(Path(a.frozen_root), Path(a.pilot132), td / "copy")
                block, _, _ = make_input(SYNTHETIC["until_ns"], SYNTHETIC["tasks"])
                res["closure"] = closure_of_copy(td / "copy", a.python, input_line(block))
            except Refused as exc:
                res["refused"] = str(exc)
        finally:
            shutil.rmtree(td, ignore_errors=True)
        text = json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
        if a.out:
            with open(a.out, "x", encoding="utf-8", newline="\n") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0 if res.get("tree", {}).get("ok") and (res.get("closure") or {}).get("ok") else 1
    req = json.loads(sys.stdin.read())
    elapsed = req.get("elapsed_ns")
    res = estimate_block(Path(a.copy), a.python, req["until_ns"], req["tasks"],
                         (lambda: elapsed) if type(elapsed) is int else None)
    sys.stdout.write(json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n")
    return 0 if res.get("status") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
