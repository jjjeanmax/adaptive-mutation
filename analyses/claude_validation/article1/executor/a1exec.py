#!/usr/bin/env python3
"""Host-side executor of protocol article1-access-control-final-1.

Subcommands: up, down, preflight, rehearsal, run-plan, verify.
Python 3.12 standard library; Docker is called through subprocess with return
codes and time limits checked.  All planning uses time.monotonic_ns() of the
host.  Protocol numbers are read from ARTICLE1_FINAL_PROTOCOL.json and
cross-checked against the generated plan; none of them has a default here.

A series is a fixed list of assignments.  A technical failure stops the series
and keeps everything collected so far; there are no selective repeats and an
existing series directory is never reused.
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True          # never write __pycache__ into the lab tree

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import time
import traceback
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARTICLE_DIR = HERE.parent
REPO = HERE.parents[3]
LAB = REPO / "experiments" / "adaptive-mtd-lab-v01"
COMPOSE = HERE / "stand" / "docker-compose.yml"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import clockprobe  # noqa: E402

PROTOCOL_ID = "article1-access-control-final-1"
PROTOCOL_SHA256 = "5e5bdad997762d5d52ceb054f56f9a2c280d4aca2187ce7e26ace73d031427e1"
PLAN_SHA256 = "ba9bc9181b681ee03763052e89003fc9dfe22b78bb6f28b34515aadc20f89f35"
NS = 1_000_000_000
ROLES = ("probe", "legit")
DERIVED = ("SHA256SUMS.json", "verify.json", "metrics.json", "metrics.md")
CLIENT_FILES = ("{role}.jsonl", "{role}_resolver.jsonl")
MATCH_TOLERANCE_NS = 5_000_000          # decision 18 of INTERPRETATION.md
STRICT_KINDS = ("main", "rehearsal")    # series whose run records are checked in full
# Executor parameters that are not protocol numbers.  All are recorded in
# series.json; INTERPRETATION.md explains each one.
DEFAULT_OPTIONS = {
    "start_margin_s": "4.0", "ready_margin_s": "0.5", "settle_s": "2.5",
    "health_timeout_s": "20", "client_exit_grace_s": "5", "setup_timeout_s": "2.0",
    "state_check_timeout_s": "2",
}


class StopError(Exception):
    """A condition that must stop the command with a non-zero exit code."""


class CommandError(StopError):
    def __init__(self, message, record):
        super().__init__(message)
        self.record = record


class TechnicalFailure(Exception):
    """A run could not be executed as designed; the series stops."""


def now() -> int:
    return time.monotonic_ns()


def clock_pair() -> list:
    a = time.monotonic_ns()
    wall = time.time_ns()
    return [a, wall, time.monotonic_ns()]


def sleep_until(target_ns: int) -> None:
    while True:
        remaining = target_ns - time.monotonic_ns()
        if remaining <= 0:
            return
        time.sleep(remaining / 1e9)


def to_ns(value) -> int:
    return int((Decimal(str(value)) * NS).to_integral_value())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def read_json(path: Path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def read_jsonl(path: Path) -> list:
    rows = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                raise ValueError("%s: empty line %d" % (path.name, number))
            try:
                rows.append(json.loads(line))
            except ValueError:
                raise ValueError("%s: line %d is not JSON" % (path.name, number))
    return rows


# --------------------------------------------------------------------------
# Frozen protocol and plan
# --------------------------------------------------------------------------
def canonical_lf(raw: bytes, pinned: str, what: str) -> bytes:
    for candidate in (raw, raw.replace(b"\r\n", b"\n")):
        if sha256_bytes(candidate) == pinned:
            return candidate
    raise StopError("%s: SHA-256 differs from the frozen value %s" % (what, pinned))


def timing_from_protocol(protocol: dict) -> dict:
    t, w = protocol["timing"], protocol["workload"]
    if (w["http_retries"] != 0 or w["connection_reuse"] is not False
            or w["probe_clients"] != 1 or w["concurrent_legitimate_clients"] != 1
            or w["legitimate_route"] != "gateway" or w["operation"] != "GET /resource"
            or t["max_inflight_per_client"] != 1):
        raise StopError("workload section of the protocol is not the implemented one")
    return {
        "slots": t["all_slots_per_client"], "post_slots": t["post_slots_per_client"],
        "horizon_ns": to_ns(t["run_horizon_s"]), "intervention_ns": to_ns(t["intervention_s"]),
        "interval_ns": to_ns(t["slot_interval_s"]), "deadline_ns": to_ns(t["action_deadline_s"]),
        "late_tolerance_ns": to_ns(t["late_start_tolerance_s"]),
        "cooldown_ns": to_ns(t["cooldown_after_reset_s"]),
        "max_clock_uncertainty_ns": to_ns(t["max_clock_uncertainty_s"]),
        "horizon_s": str(t["run_horizon_s"]), "interval_s": str(t["slot_interval_s"]),
        "deadline_s": str(t["action_deadline_s"]),
        "late_tolerance_s": str(t["late_start_tolerance_s"]),
    }


def window_slots(phase_ns: int, timing: dict) -> int:
    return sum(timing["intervention_ns"] <= phase_ns + k * timing["interval_ns"] < timing["horizon_ns"]
               for k in range(timing["slots"]))


def cross_check(protocol: dict, plan: list, timing: dict) -> None:
    if len(plan) != protocol["planned_runs"]:
        raise StopError("plan length differs from planned_runs")
    for row in plan:
        if (to_ns(row["run_horizon_s"]) != timing["horizon_ns"]
                or to_ns(row["reference_event_s"]) != timing["intervention_ns"]
                or row["slots_per_client"] != timing["slots"]
                or row["post_slots_per_client"] != timing["post_slots"]
                or row["actual_network_switch"] != (row["mode"] == "switch")):
            raise StopError("plan row %s disagrees with the protocol" % row["run_id"])
        for key in ("probe_phase_s", "legitimate_phase_s"):
            phase = to_ns(row[key])
            if not 0 <= phase < timing["interval_ns"] or window_slots(phase, timing) != timing["post_slots"]:
                raise StopError("plan row %s: phase outside the protocol" % row["run_id"])


def load_generator(lab: Path = LAB):
    spec = importlib.util.spec_from_file_location("article1_final_plan", lab / "article1_final_plan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_frozen(lab: Path = LAB, plan_path=None) -> dict:
    raw = canonical_lf((lab / "ARTICLE1_FINAL_PROTOCOL.json").read_bytes(), PROTOCOL_SHA256, "protocol")
    protocol = json.loads(raw)
    if protocol["protocol_id"] != PROTOCOL_ID:
        raise StopError("unexpected protocol id")
    gen = load_generator(lab)
    plan = gen.make_plan(protocol)
    gen.validate_plan(plan, protocol)
    encoded = gen.encode_plan(plan)
    if sha256_bytes(encoded) != PLAN_SHA256:
        raise StopError("generated plan differs from the frozen plan fingerprint")
    if plan_path is not None:
        canonical_lf(Path(plan_path).read_bytes(), PLAN_SHA256, "plan.json")
    timing = timing_from_protocol(protocol)
    cross_check(protocol, plan, timing)
    return {"protocol": protocol, "protocol_raw": raw, "plan": plan, "plan_raw": encoded,
            "timing": timing, "gen": gen}


def rehearsal_assignments(frozen: dict, date: str) -> list:
    """Eight full-length runs outside the main series, fixed order, own phases."""
    protocol, gen = frozen["protocol"], frozen["gen"]
    seed = "article1-rehearsal-%s" % date
    interval = protocol["timing"]["slot_interval_s"]
    rows = []
    for strategy in protocol["strategies"]:
        for mode in protocol["infrastructure_conditions"]:
            rows.append({
                "run_order": len(rows) + 1, "block": 0, "within_block_order": len(rows) + 1,
                "run_id": "a1-rehearsal-%s-%s-%s" % (date, strategy, mode),
                "strategy": strategy, "mode": mode,
                "probe_phase_s": gen.phase(seed, 0, "probe", interval),
                "legitimate_phase_s": gen.phase(seed, 0, "legitimate", interval),
                "run_horizon_s": protocol["timing"]["run_horizon_s"],
                "reference_event_s": protocol["timing"]["intervention_s"],
                "actual_network_switch": mode == "switch",
                "slots_per_client": protocol["timing"]["all_slots_per_client"],
                "post_slots_per_client": protocol["timing"]["post_slots_per_client"],
            })
    planned = {row["run_id"] for row in frozen["plan"]}
    if planned & {row["run_id"] for row in rows}:
        raise StopError("rehearsal identifiers intersect the main plan")
    return rows


def source_snapshot() -> dict:
    files = {}
    roots = [ARTICLE_DIR / "executor", ARTICLE_DIR / "analysis", LAB / "services" / "gateway"]
    paths = [LAB / "ARTICLE1_FINAL_PROTOCOL.json", LAB / "article1_final_plan.py"]
    for root in roots:
        paths += [p for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts]
    for path in paths:
        files[path.relative_to(REPO).as_posix()] = sha256_file(path)
    combined = sha256_bytes(json.dumps(files, sort_keys=True).encode("utf-8"))
    return {"files": files, "combined_sha256": combined,
            "git_commit_env": os.environ.get("GITHUB_SHA")}


# --------------------------------------------------------------------------
# Commands and the Docker stand
# --------------------------------------------------------------------------
class Runner:
    """Runs external commands, records every call, raises on failure."""

    def __init__(self, log_path=None, exec_fn=subprocess.run):
        self.log_path = log_path
        self.exec_fn = exec_fn

    def run(self, argv, *, timeout_s, check=True, env=None, purpose="") -> dict:
        rec = {"argv": list(argv), "purpose": purpose, "start_mono_ns": now(),
               "start_wall_ns": time.time_ns(), "rc": None, "timed_out": False,
               "stdout": "", "stderr": "", "os_error": None}
        try:
            # Bytes that are not UTF-8 (a Docker message, a container log) must not
            # abort the executor: they are replaced, the command still counts.
            done = self.exec_fn(list(argv), capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=timeout_s, env=env)
            rec.update(rc=done.returncode, stdout=done.stdout or "", stderr=done.stderr or "")
        except subprocess.TimeoutExpired:
            rec["timed_out"] = True
        except OSError as exc:
            rec["os_error"] = "%s: %s" % (type(exc).__name__, exc)
        rec["end_mono_ns"] = now()
        if self.log_path is not None:
            short = dict(rec, stdout=rec["stdout"][-2000:], stderr=rec["stderr"][-2000:])
            with open(self.log_path, "a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(short, ensure_ascii=False) + "\n")
        if check and rec["rc"] != 0:
            why = ("time limit %ss exceeded" % timeout_s if rec["timed_out"]
                   else rec["os_error"] or "exit code %s: %s" % (rec["rc"], rec["stderr"].strip()[-300:]))
            raise CommandError("command failed (%s): %s" % (" ".join(argv), why), rec)
        return rec


def command_summary(rec: dict, tolerated: bool) -> dict:
    return {"argv": rec["argv"], "start_mono_ns": rec["start_mono_ns"],
            "end_mono_ns": rec["end_mono_ns"], "start_wall_ns": rec["start_wall_ns"],
            "rc": rec["rc"], "timed_out": rec["timed_out"], "os_error": rec["os_error"],
            "stderr": rec["stderr"].strip()[-300:], "error_tolerated_by_design": tolerated}


class DockerStand:
    NET = "adaptive_mtd_lab"
    PROJECT = "a1v"
    CONTAINERS = {"gateway": "a1v_gateway", "A": "a1v_internal_a", "B": "a1v_internal_b",
                  "probe": "a1v_probe", "legit": "a1v_legit"}
    IPS = {"gateway": "172.28.100.10", "A": "172.28.100.11", "B": "172.28.100.12",
           "probe": "172.28.100.20", "legit": "172.28.100.21"}
    TARGET_NAME, GATEWAY_NAME, PORT = "target", "gateway", 8080
    allow_test_hooks = False

    def __init__(self, runner: Runner, live_dir: Path, options: dict):
        self.runner = runner
        self.live = Path(live_dir)
        self.options = options

    def describe(self) -> dict:
        return {"kind": "docker", "network": self.NET, "containers": self.CONTAINERS,
                "ips": self.IPS, "gateway_source_ips": [self.IPS["gateway"]],
                "target_name": self.TARGET_NAME, "gateway_name": self.GATEWAY_NAME,
                "port": self.PORT, "compose_file": COMPOSE.relative_to(REPO).as_posix()}

    def ip(self, key: str) -> str:
        return self.IPS[key]

    def compose(self, *args, timeout_s=900, check=True) -> dict:
        env = dict(os.environ, A1V_LIVE=str(self.live))
        argv = ["docker", "compose", "-p", self.PROJECT, "-f", str(COMPOSE), *args]
        return self.runner.run(argv, timeout_s=timeout_s, check=check, env=env, purpose="compose")

    def _net(self, into: list, verb: str, key: str, *, tolerated: bool, purpose: str) -> None:
        argv = ["docker", "network", verb]
        if verb == "connect":
            argv += ["--ip", self.IPS[key], "--alias", self.TARGET_NAME]
        argv += [self.NET, self.CONTAINERS[key]]
        try:
            rec = self.runner.run(argv, timeout_s=30, check=not tolerated, purpose=purpose)
        except CommandError as exc:
            into.append(command_summary(exc.record, tolerated))
            raise
        if tolerated and (rec["timed_out"] or rec["os_error"]):
            into.append(command_summary(rec, tolerated))
            raise CommandError("docker did not run: %s" % " ".join(argv), rec)
        into.append(command_summary(rec, tolerated))

    def reset_to_a(self, into: list) -> None:
        """Same three commands as scripts/reset_to_a.sh."""
        self._net(into, "disconnect", "B", tolerated=True, purpose="reset")
        self._net(into, "disconnect", "A", tolerated=True, purpose="reset")
        self._net(into, "connect", "A", tolerated=False, purpose="reset")

    def switch_to_b(self, into: list) -> None:
        """Historical mechanism of scripts/mutate_to_b.sh: break, then make."""
        self._net(into, "disconnect", "A", tolerated=False, purpose="switch")
        self._net(into, "disconnect", "B", tolerated=True, purpose="switch")
        self._net(into, "connect", "B", tolerated=False, purpose="switch")

    def check_state(self, role: str, also_ip=None) -> dict:
        argv = ["docker", "exec", self.CONTAINERS[role], "python", "-B", "/executor/client.py",
                "check", "--target-name", self.TARGET_NAME, "--gateway-name", self.GATEWAY_NAME,
                "--port", str(self.PORT), "--timeout-s", self.options["state_check_timeout_s"]]
        if also_ip:
            argv += ["--also-ip", also_ip]
        rec = self.runner.run(argv, timeout_s=30, purpose="state_check")
        try:
            return json.loads(rec["stdout"])
        except ValueError:
            raise StopError("state check printed no JSON: %r" % rec["stdout"][-200:])

    def topology(self):
        rec = self.runner.run(["docker", "network", "inspect", self.NET], timeout_s=30,
                              purpose="network_inspect")
        try:
            raw = json.loads(rec["stdout"])
            summary = {c["Name"]: c["IPv4Address"].split("/")[0]
                       for c in (raw[0].get("Containers") or {}).values()}
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise StopError("network inspect output not understood (%s): %r"
                            % (type(exc).__name__, rec["stdout"][-200:]))
        return raw, summary

    def expected_topology(self, instance: str) -> dict:
        exp = {self.CONTAINERS[k]: self.IPS[k] for k in ("gateway", "probe", "legit")}
        exp[self.CONTAINERS[instance]] = self.IPS[instance]
        return exp

    def client_dirs(self, role: str, kind: str, run_id: str):
        return self.live / role / kind / run_id, "/out/%s/%s" % (kind, run_id)

    def start_client(self, role: str, args: list, stdout, stderr):
        argv = ["docker", "exec", self.CONTAINERS[role], "python", "-B",
                "/executor/client.py", "run", *args]
        return argv, subprocess.Popen(argv, stdout=stdout, stderr=stderr)

    def extra_client_args(self) -> list:
        return []

    def live_logs(self) -> dict:
        return {"gateway": self.live / "gateway" / "gateway.jsonl",
                "target_A": self.live / "target_a" / "target_A.jsonl",
                "target_B": self.live / "target_b" / "target_B.jsonl"}


def state_matches(stand, state: dict, instance: str) -> bool:
    try:
        return (state["resolved"]["ip"] == stand.ip(instance)
                and state["direct"]["outcome"] == "ok"
                and state["direct"]["responder_instance"] == instance
                and state["gateway"]["outcome"] == "ok"
                and state["gateway"]["responder_instance"] == instance)
    except (KeyError, TypeError):
        return False


def wait_state(stand, instance: str, options: dict, also_ip=None) -> dict:
    """Poll both client containers until the stand is in the expected state."""
    start, attempts = now(), 0
    limit = to_ns(options["health_timeout_s"])
    while True:
        attempts += 1
        last, good = {}, True
        for role in ROLES:
            try:
                state = stand.check_state(role, also_ip)
            except StopError as exc:
                state = {"error": str(exc)}
            last[role] = state
            good = good and state_matches(stand, state, instance)
        result = {"expected_instance": instance, "attempts": attempts,
                  "elapsed_ms": (now() - start) / 1e6, "last": last, "ok": good}
        if good:
            return result
        if now() - start > limit:
            raise TechnicalFailure("state check for %s failed after %d attempts: %s"
                                   % (instance, attempts, json.dumps(last)[:600]))
        time.sleep(0.2)


# --------------------------------------------------------------------------
# Client log checks shared by the executor and verify
# --------------------------------------------------------------------------
def check_client_log(path: Path, *, role, run_id, strategy, t0_ns, phase_s, timing,
                     allow_test_hooks=False, deadline_overrun_limit_ns=50_000_000) -> dict:
    problems, warnings = [], []
    out = {"problems": problems, "warnings": warnings, "header": None, "slots": [], "footer": None,
           "max_deadline_overrun_ns": 0}
    try:
        rows = read_jsonl(path)
    except (OSError, ValueError) as exc:
        problems.append("%s: unreadable: %s" % (path.name, exc))
        return out
    if len(rows) < 2 or rows[0].get("type") != "header" or rows[-1].get("type") != "footer":
        problems.append("%s: header or footer line is missing" % path.name)
        return out
    header, footer, slots = rows[0], rows[-1], rows[1:-1]
    out.update(header=header, footer=footer, slots=slots)
    phase_ns = to_ns(phase_s)
    expected = {"role": role, "run_id": run_id, "strategy": strategy, "t0_mono_ns": t0_ns,
                "phase_ns": phase_ns, "slots": timing["slots"],
                "interval_ns": timing["interval_ns"], "deadline_ns": timing["deadline_ns"],
                "late_tolerance_ns": timing["late_tolerance_ns"],
                "horizon_ns": timing["horizon_ns"], "http_retries": 0,
                "connection_reuse": False}
    for key, value in expected.items():
        if header.get(key) != value:
            problems.append("%s: header %s is %r, expected %r" % (path.name, key, header.get(key), value))
    if not allow_test_hooks and any((header.get("test_hooks") or {}).values()):
        problems.append("%s: test hooks were active" % path.name)
    if header.get("ready_in_time") is not True:
        problems.append("%s: client was not ready %s ns before t0" % (path.name, header.get("ready_margin_ns")))
    if footer.get("status") != "complete":
        problems.append("%s: footer status %r" % (path.name, footer.get("status")))
    if len(slots) != timing["slots"] or any(s.get("type") != "slot" for s in slots):
        problems.append("%s: %d slot lines, expected %d" % (path.name, len(slots), timing["slots"]))
        return out
    in_window, prev_end = 0, None
    for k, slot in enumerate(slots):
        scheduled = t0_ns + phase_ns + k * timing["interval_ns"]
        tag = "%s slot %d" % (path.name, k)
        if slot.get("slot") != k or slot.get("scheduled_mono_ns") != scheduled:
            problems.append("%s: index or planned time is wrong" % tag)
            continue
        if timing["intervention_ns"] <= scheduled - t0_ns < timing["horizon_ns"]:
            in_window += 1
        outcome = slot.get("outcome")
        if outcome in ("skipped_busy", "skipped_late"):
            if slot.get("admitted") or slot.get("http_attempted") or slot.get("request_sent") \
                    or slot.get("start_mono_ns") is not None:
                problems.append("%s: a skipped slot carries an HTTP attempt" % tag)
            if outcome == "skipped_busy" and not (prev_end is not None and prev_end > scheduled):
                problems.append("%s: skipped_busy without an outstanding action" % tag)
            continue
        start, end = slot.get("start_mono_ns"), slot.get("end_mono_ns")
        if not slot.get("admitted") or start is None or end is None or outcome is None:
            problems.append("%s: admitted action without times or outcome" % tag)
            continue
        if not scheduled <= slot["decided_mono_ns"] <= start <= end:
            problems.append("%s: times are not ordered" % tag)
        if slot["decided_mono_ns"] - scheduled > timing["late_tolerance_ns"]:
            problems.append("%s: admitted later than the tolerance" % tag)
        if slot["decided_mono_ns"] - t0_ns >= timing["horizon_ns"]:
            problems.append("%s: admitted after the horizon" % tag)
        if prev_end is not None and prev_end > scheduled:
            problems.append("%s: two actions in flight" % tag)
        overrun = end - (scheduled + timing["deadline_ns"])
        out["max_deadline_overrun_ns"] = max(out["max_deadline_overrun_ns"], overrun)
        if outcome == "ok" and overrun >= 0:
            # Success must end strictly before the deadline (protocol: "before the action deadline").
            problems.append("%s: success recorded at or after the deadline" % tag)
        if overrun > deadline_overrun_limit_ns:
            # Not served in any case (the outcome is not ok); reported, the series is not stopped.
            warnings.append("%s: action outlived its deadline by %d ns" % (tag, overrun))
        if slot.get("request_sent") and not slot.get("http_attempted"):
            problems.append("%s: request sent without a connection attempt" % tag)
        prev_end = end
    if in_window != timing["post_slots"]:
        problems.append("%s: %d planned slots in the window, expected %d"
                        % (path.name, in_window, timing["post_slots"]))
    return out


# --------------------------------------------------------------------------
# One run and one series
# --------------------------------------------------------------------------
def client_args(stand, role, assignment, t0_ns, timing, options, view_dir) -> list:
    strategy = assignment["strategy"] if role == "probe" else "gateway"
    phase = assignment["probe_phase_s"] if role == "probe" else assignment["legitimate_phase_s"]
    desc = stand.describe()
    return ["--role", role, "--strategy", strategy, "--t0-ns", str(t0_ns),
            "--phase-s", format(Decimal(str(phase)), "f"), "--slots", str(timing["slots"]),
            "--interval-s", timing["interval_s"], "--deadline-s", timing["deadline_s"],
            "--late-tolerance-s", timing["late_tolerance_s"], "--horizon-s", timing["horizon_s"],
            "--target-name", desc["target_name"], "--gateway-name", desc["gateway_name"],
            "--port", str(desc["port"]), "--run-id", assignment["run_id"],
            "--out", "%s/%s.jsonl" % (view_dir, role),
            "--resolver-out", "%s/%s_resolver.jsonl" % (view_dir, role),
            "--setup-timeout-s", options["setup_timeout_s"],
            "--ready-margin-s", options["ready_margin_s"], *stand.extra_client_args()]


def slice_file(source: Path, start: int, end: int, target: Path) -> dict:
    data = b""
    if source.exists() and end > start:
        with open(source, "rb") as handle:
            handle.seek(start)
            data = handle.read(end - start)
    target.write_bytes(data)
    return {"source": source.name, "start_offset": start, "end_offset": end,
            "lines": data.count(b"\n")}


def file_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def execute_run(stand, timing: dict, assignment: dict, kind: str, run_dir: Path, options: dict) -> dict:
    run_id = assignment["run_id"]
    run_dir.mkdir(parents=True, exist_ok=False)
    run = {"run_id": run_id, "kind": kind, "assignment": assignment, "status": "technical_failure",
           "reason": None, "timing": timing, "options": options, "stand": stand.describe(),
           "clock_pair_start": clock_pair(), "t0_mono_ns": None}
    procs, handles = {}, []
    try:
        reset = {"commands": []}
        run["reset"] = reset
        try:
            stand.reset_to_a(reset["commands"])
        except CommandError as exc:
            raise TechnicalFailure("reset to A: %s" % exc)
        reset["state"] = wait_state(stand, "A", options)
        raw, summary = stand.topology()
        write_json(run_dir / "network_before.json", raw)
        run["topology_before"] = summary
        if summary != stand.expected_topology("A"):
            raise TechnicalFailure("topology before the run is not state A: %s" % summary)
        logs = stand.live_logs()
        offsets = {name: file_size(path) for name, path in logs.items()}
        cool = now()
        sleep_until(cool + timing["cooldown_ns"])
        run["cooldown"] = {"start_mono_ns": cool, "end_mono_ns": now()}

        t0 = now() + to_ns(options["start_margin_s"])
        run["t0_mono_ns"] = t0
        run["clients"] = {}
        host_dirs = {}
        for role in ROLES:
            host_dir, view = stand.client_dirs(role, kind, run_id)
            host_dir.mkdir(parents=True, exist_ok=False)
            host_dirs[role] = host_dir
            out = open(run_dir / ("%s.stdout" % role), "wb")
            err = open(run_dir / ("%s.stderr" % role), "wb")
            handles += [out, err]
            args = client_args(stand, role, assignment, t0, timing, options, view)
            launched = now()
            argv, proc = stand.start_client(role, args, out, err)
            procs[role] = proc
            run["clients"][role] = {"argv": argv, "launched_mono_ns": launched, "rc": None}

        interv = {"mode": assignment["mode"], "requested_mono_ns": t0 + timing["intervention_ns"],
                  "commands": [], "network_changed": False}
        run["intervention"] = interv
        sleep_until(interv["requested_mono_ns"])
        interv["actual_start_mono_ns"] = now()
        switch_error = None
        if assignment["mode"] == "switch":
            interv["network_changed"] = True
            try:
                stand.switch_to_b(interv["commands"])
            except CommandError as exc:
                switch_error = str(exc)
        elif assignment["mode"] != "static":
            raise TechnicalFailure("unknown mode %r" % assignment["mode"])
        interv["actual_end_mono_ns"] = now()
        if switch_error:
            raise TechnicalFailure("switch to B: %s" % switch_error)

        drain_end = t0 + timing["horizon_ns"] + timing["deadline_ns"]
        exit_limit = drain_end + to_ns(options["client_exit_grace_s"])
        for role in ROLES:
            try:
                rc = procs[role].wait(timeout=max(0.0, (exit_limit - now()) / 1e9))
            except subprocess.TimeoutExpired:
                raise TechnicalFailure("%s client did not exit in time" % role)
            run["clients"][role].update(rc=rc, exit_seen_mono_ns=now())
        for role in ROLES:
            if run["clients"][role]["rc"] != 0:
                raise TechnicalFailure("%s client exit code %s" % (role, run["clients"][role]["rc"]))
        sleep_until(drain_end + to_ns(options["settle_s"]))

        raw, summary = stand.topology()
        write_json(run_dir / "network_after.json", raw)
        run["topology_after"] = summary
        final = "B" if assignment["mode"] == "switch" else "A"
        if summary != stand.expected_topology(final):
            raise TechnicalFailure("topology after the run is not state %s: %s" % (final, summary))
        run["log_slices"] = {
            name: slice_file(path, offsets[name], file_size(path), run_dir / ("%s.slice.jsonl" % name))
            for name, path in logs.items()}
        problems = []
        for role in ROLES:
            for pattern in CLIENT_FILES:
                name = pattern.format(role=role)
                if not (host_dirs[role] / name).exists():
                    raise TechnicalFailure("client file %s is missing" % name)
                shutil.copyfile(host_dirs[role] / name, run_dir / name)
            checked = check_client_log(
                run_dir / ("%s.jsonl" % role), role=role, run_id=run_id,
                strategy=assignment["strategy"] if role == "probe" else "gateway", t0_ns=t0,
                phase_s=assignment["probe_phase_s" if role == "probe" else "legitimate_phase_s"],
                timing=timing, allow_test_hooks=stand.allow_test_hooks)
            problems += checked["problems"]
        if problems:
            raise TechnicalFailure("client log check: " + "; ".join(problems[:5]))
        run["status"] = "executed"
    except TechnicalFailure as exc:
        run["reason"] = str(exc)
    except StopError as exc:
        run["reason"] = "command error: %s" % exc
    except Exception as exc:
        # Anything unforeseen (unreadable Docker output, file error, programming
        # error) is a technical failure of this run.  The record is kept and
        # the series stops; nothing is repeated.
        run["status"] = "technical_failure"
        run["reason"] = "unexpected %s: %s" % (type(exc).__name__, exc)
        run["traceback"] = traceback.format_exc()
    except BaseException as exc:          # interruption of the executor itself
        run["status"] = "technical_failure"
        run["reason"] = "executor interrupted: %s" % type(exc).__name__
        raise
    finally:
        for proc in procs.values():
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
            except (OSError, subprocess.SubprocessError):
                pass
        for handle in handles:
            handle.close()
        run["clock_pair_end"] = clock_pair()
        write_json(run_dir / "run.json", run)
    return run


def write_sums(series_dir: Path) -> dict:
    sums = {}
    for path in sorted(series_dir.rglob("*")):
        if path.is_file() and path.name not in DERIVED:
            sums[path.relative_to(series_dir).as_posix()] = sha256_file(path)
    write_json(series_dir / "SHA256SUMS.json", sums)
    return sums


def run_series(stand, evidence: Path, kind: str, assignments: list, frozen: dict,
               options: dict, timing=None, snapshot=None) -> dict:
    """Execute the assignments in order; stop at the first technical failure."""
    timing = timing or frozen["timing"]
    series_dir = evidence / kind
    series_dir.mkdir(parents=True, exist_ok=False)     # an existing series is never reused
    (series_dir / "protocol.json").write_bytes(frozen["protocol_raw"])
    plan_bytes = (frozen["plan_raw"] if kind == "main"
                  else (json.dumps(assignments, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    (series_dir / "plan.json").write_bytes(plan_bytes)
    series = {"kind": kind, "protocol_id": frozen["protocol"]["protocol_id"],
              "protocol_sha256": sha256_bytes(frozen["protocol_raw"]),
              "plan_sha256": sha256_bytes(plan_bytes), "timing": timing, "options": options,
              "stand": stand.describe(), "planned_runs": len(assignments),
              "source_snapshot_sha256": (snapshot or {}).get("combined_sha256"),
              "created_clock_pair": clock_pair(),
              "stopping_rule": "first technical failure stops the series; no selective repeats"}
    write_json(series_dir / "series.json", series)
    rows = [dict(a, status="not_started", reason=None, t0_mono_ns=None,
                 start_wall_ns=None, end_wall_ns=None, files={}) for a in assignments]
    manifest = {"kind": kind, "planned": len(rows), "counts": {}, "assignments": rows,
                "evidence_kind": "новое измерение"}

    def save():
        manifest["counts"] = {s: sum(r["status"] == s for r in rows)
                              for s in ("executed", "technical_failure", "not_started")}
        write_json(series_dir / "manifest.json", manifest)

    def run_files(run_dir):
        return ({p.name: sha256_file(p) for p in sorted(run_dir.iterdir()) if p.is_file()}
                if run_dir.is_dir() else {})

    save()
    try:
        for row, assignment in zip(rows, assignments):
            run_dir = series_dir / "runs" / assignment["run_id"]
            try:
                run = execute_run(stand, timing, assignment, kind, run_dir, options)
            except BaseException as exc:
                # The run was started: it may never stay "not_started" in the manifest.
                row.update(status="technical_failure", files=run_files(run_dir),
                           reason="executor aborted: %s: %s" % (type(exc).__name__, exc))
                save()
                raise
            row.update(status=run["status"], reason=run["reason"], t0_mono_ns=run["t0_mono_ns"],
                       start_wall_ns=run["clock_pair_start"][1], end_wall_ns=run["clock_pair_end"][1],
                       files=run_files(run_dir))
            save()
            print("[%s] %d/%d %s: %s%s" % (kind, row["run_order"], len(rows), row["run_id"], row["status"],
                                           " (%s)" % row["reason"] if row["reason"] else ""), flush=True)
            if run["status"] != "executed":
                break
    finally:
        # Written on every way out, so that a stopped series is still a closed,
        # checksummed record that verify can read.
        manifest["live_logs"] = {name: {"sha256": sha256_file(path), "bytes": file_size(path)}
                                 for name, path in stand.live_logs().items() if path.exists()}
        save()
        write_sums(series_dir)
    return manifest


# --------------------------------------------------------------------------
# verify: offline checks of a series directory (no Docker)
# --------------------------------------------------------------------------
def match_points(intervals: list, points: list):
    """One-to-one matching of points to intervals.

    intervals: (low, high, key); points: (time, key).  Points are taken in time
    order; each goes to the free interval with the same key that contains it
    and ends first.  Returns (pairs, unmatched interval indexes, unmatched
    point indexes).
    """
    free = set(range(len(intervals)))
    pairs, lost_points = [], []
    for pi in sorted(range(len(points)), key=lambda i: points[i][0]):
        when, key = points[pi]
        fits = [ii for ii in free if intervals[ii][2] == key
                and intervals[ii][0] <= when <= intervals[ii][1]]
        if fits:
            best = min(fits, key=lambda ii: intervals[ii][1])
            free.discard(best)
            pairs.append((best, pi))
        else:
            lost_points.append(pi)
    return pairs, sorted(free), sorted(lost_points)


def wall_offsets(header: dict, footer: dict):
    """Bounds of (wall - monotonic) of one client process over its run."""
    pairs = [header["clock_pair_start"], footer["clock_pair_end"]]
    lows = [p[1] - p[2] for p in pairs]
    highs = [p[1] - p[0] for p in pairs]
    return min(lows), max(highs)


def expected_commands(stand: dict, which: str) -> list:
    """argv of the three reset or switch commands for a recorded stand description."""
    net, names, ips, alias = stand["network"], stand["containers"], stand["ips"], stand["target_name"]

    def off(key):
        return ["docker", "network", "disconnect", net, names[key]]

    def on(key):
        return ["docker", "network", "connect", "--ip", ips[key], "--alias", alias, net, names[key]]

    return [off("B"), off("A"), on("A")] if which == "reset" else [off("A"), off("B"), on("B")]


def check_run_record(run_dir: Path, run: dict, row: dict, timing: dict) -> tuple:
    """run.json and the network inspections of one run of a main or rehearsal series.

    Everything the protocol demands around the measured workload must be on
    record: the return to A with its three commands, the state check from both
    client containers, the topology before and after, the cooldown, the exit
    codes of the clients and the exact switch commands.  Returns (problems,
    warnings).
    """
    problems, warnings = [], []
    stand = run.get("stand") or {}
    try:
        names, ips = stand["containers"], stand["ips"]
        want_reset, want_switch = expected_commands(stand, "reset"), expected_commands(stand, "switch")
        topo = {inst: {names[k]: ips[k] for k in ("gateway", "probe", "legit", inst)} for inst in ("A", "B")}
    except (KeyError, TypeError):
        return ["run.json has no usable stand description"], warnings
    t0 = run["t0_mono_ns"]
    switch = row["mode"] == "switch"

    def did_not_run(cmd):
        return bool(cmd.get("timed_out") or cmd.get("os_error") or cmd.get("rc") is None)

    reset = run.get("reset") or {}
    cmds = reset.get("commands") or []
    if [c.get("argv") for c in cmds] != want_reset:
        problems.append("reset commands differ from the three historical commands")
    elif any(did_not_run(c) for c in cmds) or cmds[2].get("rc") != 0:
        problems.append("reset return codes are not as designed: %s" % [c.get("rc") for c in cmds])
    state = reset.get("state") or {}
    last = state.get("last") or {}
    if state.get("ok") is not True or state.get("expected_instance") != "A" or set(last) != set(ROLES):
        problems.append("state A was not confirmed from both client containers after the reset")
    else:
        for role in ROLES:
            try:
                seen = last[role]
                good = (seen["resolved"]["ip"] == ips["A"] and seen["direct"]["outcome"] == "ok"
                        and seen["direct"]["responder_instance"] == "A"
                        and seen["gateway"]["outcome"] == "ok"
                        and seen["gateway"]["responder_instance"] == "A")
            except (KeyError, TypeError):
                good = False
            if not good:
                problems.append("recorded state check of the %s container is not state A" % role)
    cool = run.get("cooldown") or {}
    c_start, c_end = cool.get("start_mono_ns"), cool.get("end_mono_ns")
    if not isinstance(c_start, int) or not isinstance(c_end, int) or c_end - c_start < timing["cooldown_ns"]:
        problems.append("cooldown after the reset is missing or shorter than %d ns" % timing["cooldown_ns"])
    elif not (all(isinstance(c.get("end_mono_ns"), int) and c["end_mono_ns"] <= c_start for c in cmds)
              and c_end <= t0):
        problems.append("reset, cooldown and t0 are not in this order")
    if run.get("topology_before") != topo["A"]:
        problems.append("topology before the run is not state A")
    final = "B" if switch else "A"
    if run.get("topology_after") != topo[final]:
        problems.append("topology after the run is not state %s" % final)
    clients = run.get("clients") or {}
    for role in ROLES:
        one = clients.get(role) or {}
        if one.get("rc") != 0 or not isinstance(one.get("launched_mono_ns"), int) \
                or one["launched_mono_ns"] >= t0:
            problems.append("%s client: exit code or launch time is not as designed" % role)
    interv = run.get("intervention") or {}
    icmds = interv.get("commands") or []
    a_start, a_end = interv.get("actual_start_mono_ns"), interv.get("actual_end_mono_ns")
    if not isinstance(a_start, int) or not isinstance(a_end, int) or a_end < a_start:
        problems.append("actual intervention times are missing")
    else:
        if switch:
            if [c.get("argv") for c in icmds] != want_switch:
                problems.append("switch commands differ from the three historical commands")
            elif any(did_not_run(c) for c in icmds):
                problems.append("a switch command did not run")
            else:
                times = [a_start] + [t for c in icmds for t in (c.get("start_mono_ns"), c.get("end_mono_ns"))] + [a_end]
                if not all(isinstance(t, int) for t in times) or times != sorted(times):
                    problems.append("switch command times are not ordered")
        delay = a_start - interv.get("requested_mono_ns", a_start)
        if delay > timing["late_tolerance_ns"]:
            warnings.append("intervention started %d ns after the requested moment" % delay)
    slices = run.get("log_slices") or {}
    for name in ("gateway", "target_A", "target_B"):
        try:
            lines = len(read_jsonl(run_dir / ("%s.slice.jsonl" % name)))
        except (OSError, ValueError):
            continue                      # reported by the receiver log check
        if (slices.get(name) or {}).get("lines") != lines:
            problems.append("%s slice has %d lines, run.json records %r"
                            % (name, lines, (slices.get(name) or {}).get("lines")))
    # Endpoints as Docker reports them: an endpoint that was not touched keeps its identifier.
    try:
        ends = []
        for name in ("network_before.json", "network_after.json"):
            raw = read_json(run_dir / name)
            ends.append({c["Name"]: (c.get("EndpointID"), c.get("MacAddress"), c["IPv4Address"].split("/")[0])
                         for c in (raw[0].get("Containers") or {}).values()})
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        problems.append("network inspection unreadable: %s" % type(exc).__name__)
        return problems, warnings
    before, after = ends
    if {n: v[2] for n, v in before.items()} != run.get("topology_before") \
            or {n: v[2] for n, v in after.items()} != run.get("topology_after"):
        problems.append("network inspection files disagree with the topology in run.json")
    for key in ("gateway", "probe", "legit") + (() if switch else ("A",)):
        if before.get(names[key]) != after.get(names[key]):
            problems.append("endpoint of %s changed during the run" % names[key])
    return problems, warnings


def check_strategy(stream: dict, resolutions: list, strategy: str, stand: dict, name: str) -> list:
    """Replay of the address policy of one stream from its own records.

    cached_ip and gateway never resolve after setup; resolve_each_request
    resolves in every admitted action; refresh_after_failure resolves exactly
    in the admitted action that follows a not-ok admitted action (or a failed
    refresh).  The attempted address must be the one the policy gives and must
    belong to the stand.
    """
    problems = []
    header, slots, footer = stream["header"], stream["slots"], stream["footer"]
    ips = stand.get("ips") or {}
    allowed = {ips.get("gateway")} if strategy == "gateway" else {ips.get("A"), ips.get("B")}
    setup = header.get("setup_resolutions") or []
    saved = header.get("saved_ip_at_start")
    want_setup = {"cached_ip": (stand.get("target_name"), ips.get("A")),
                  "refresh_after_failure": (stand.get("target_name"), ips.get("A")),
                  "gateway": (stand.get("gateway_name"), ips.get("gateway"))}.get(strategy)
    if want_setup is None:
        if setup or saved is not None:
            problems.append("%s: a setup resolution in a stream that must not have one" % name)
    elif (len(setup) != 1 or setup[0].get("name") != want_setup[0] or setup[0].get("status") != "ok"
          or setup[0].get("next_resolved_ip") != want_setup[1] or saved != want_setup[1]):
        problems.append("%s: setup is not one successful resolution of %s to %s" % ((name,) + want_setup))
    flag, resolved = False, []
    for slot in slots:
        tag = "%s slot %s" % (name, slot.get("slot"))
        if not slot.get("admitted"):
            if slot.get("resolved_this_action") or slot.get("attempted_ip") is not None:
                problems.append("%s: a skipped slot carries a resolution or an address" % tag)
            continue
        want = strategy == "resolve_each_request" or (strategy == "refresh_after_failure" and flag)
        if bool(slot.get("resolved_this_action")) != want:
            problems.append("%s: a name resolution is %s here by the strategy"
                            % (tag, "required" if want else "forbidden"))
        ip = saved
        if slot.get("resolved_this_action"):
            resolved.append(slot)
            if slot.get("resolution_status") == "ok":
                ip = slot.get("resolved_ip")
                if strategy == "refresh_after_failure":
                    saved, flag = ip, False
            else:
                ip = None
        if ip is None:
            if slot.get("attempted_ip") is not None or slot.get("http_attempted") \
                    or slot.get("outcome") not in ("dns_error", "deadline_exceeded"):
                problems.append("%s: an HTTP attempt or a wrong outcome without a resolved address" % tag)
        else:
            if slot.get("attempted_ip") != ip:
                problems.append("%s: attempted %s, the strategy gives %s" % (tag, slot.get("attempted_ip"), ip))
            if ip not in allowed:
                problems.append("%s: address %s does not belong to the stand" % (tag, ip))
        if strategy == "refresh_after_failure" and slot.get("outcome") != "ok":
            flag = True
    calls = [r for r in resolutions if r.get("type") == "resolution" and r.get("purpose") != "setup"]
    logged = [(r.get("slot"), r.get("status"), r.get("next_resolved_ip"), r.get("actual_attempted_ip"))
              for r in calls]
    wanted = [(s.get("slot"), s.get("resolution_status"), s.get("resolved_ip"), s.get("attempted_ip"))
              for s in resolved]
    if logged != wanted:
        problems.append("%s: resolver log (%d calls) disagrees with the slot records (%d resolutions)"
                        % (name, len(logged), len(wanted)))
    if sum(r.get("purpose") == "setup" for r in resolutions) != len(setup):
        problems.append("%s: setup lines of the resolver log disagree with the header" % name)
    if sum(r.get("type") == "late_completion" for r in resolutions) > (footer.get("abandoned_resolutions") or 0):
        problems.append("%s: more late completions than abandoned resolutions" % name)
    return problems


def check_responders(streams: dict, target: list, row: dict, interv: dict, stand: dict,
                     tolerance_ns: int) -> list:
    """Which instance may have answered when, and no request without a client record.

    Static run: B is not attached, so no record may name B.  Switch run: A is
    detached by the first command and B attached by the third, so A cannot
    receive a request that started after the last command ended and B cannot
    answer one that ended before the first command started.
    """
    problems = []
    slots = [s for st in streams.values() for s in st["slots"] if s.get("responder_instance") is not None]
    if row["mode"] != "switch":
        count = sum(s["responder_instance"] == "B" for s in slots) + sum(r.get("instance") == "B" for r in target)
        if count:
            problems.append("%d records name instance B in a static run" % count)
    else:
        cmds = interv.get("commands") or []
        try:
            first, last = cmds[0]["start_mono_ns"], cmds[-1]["end_mono_ns"]
            late_a = (sum(s["responder_instance"] == "A" and s["start_mono_ns"] > last + tolerance_ns for s in slots)
                      + sum(r.get("instance") == "A" and r["t_recv_mono_ns"] > last + tolerance_ns for r in target))
            early_b = (sum(s["responder_instance"] == "B" and s["end_mono_ns"] < first - tolerance_ns for s in slots)
                       + sum(r.get("instance") == "B" and r["t_recv_mono_ns"] < first - tolerance_ns for r in target))
        except (KeyError, IndexError, TypeError):
            return ["switch command times unusable for the responder check"]
        if late_a:
            problems.append("%d records name instance A after the switch was complete" % late_a)
        if early_b:
            problems.append("%d records name instance B before the switch started" % early_b)
    ips = stand.get("ips") or {}
    client_ips = {ips.get(role) for role in ROLES} - {None}
    known = {(s.get("local_ip"), s.get("local_port")) for st in streams.values() for s in st["slots"]
             if s.get("local_port") is not None}
    extra = sum(r.get("client_ip") in client_ips and (r.get("client_ip"), r.get("client_port")) not in known
                for r in target)
    if extra:
        problems.append("%d receiver records come from a client address and port that no slot record has" % extra)
    return problems


def verify_run(series_dir: Path, row: dict, timing: dict, tolerance_ns: int, allow_test_hooks: bool,
               strict: bool = False) -> dict:
    run_id = row["run_id"]
    run_dir = series_dir / "runs" / run_id
    problems = []
    counters = {k: 0 for k in (
        "client_ok", "client_ok_direct", "client_ok_gateway", "direct_ok_matched_target",
        "gateway_ok_matched_gateway_log", "gateway_ok_matched_target", "client_ok_unmatched",
        "target_records", "target_records_unmatched", "target_served_client_not_ok",
        "gateway_records", "gateway_records_200", "gateway_records_200_unmatched")}
    result = {"run_id": run_id, "problems": problems, "warnings": [], "counters": counters}
    try:
        run = read_json(run_dir / "run.json")
    except (OSError, ValueError) as exc:
        problems.append("run.json unreadable: %s" % exc)
        return result
    if run.get("status") != "executed" or run.get("t0_mono_ns") != row.get("t0_mono_ns"):
        problems.append("run.json status or t0 disagrees with the manifest")
        return result
    t0 = run["t0_mono_ns"]
    for key in ("run_id", "strategy", "mode", "probe_phase_s", "legitimate_phase_s"):
        if run["assignment"].get(key) != row.get(key):
            problems.append("run.json assignment %s disagrees with the manifest" % key)
    if run.get("timing") != timing:
        problems.append("run.json timing disagrees with the series")
    interv = run.get("intervention", {})
    commands = interv.get("commands", [])
    if interv.get("requested_mono_ns") != t0 + timing["intervention_ns"]:
        problems.append("intervention was not requested at t0 + intervention time")
    if interv.get("actual_start_mono_ns", 0) < interv.get("requested_mono_ns", 1):
        problems.append("intervention started before the requested time")
    if row["mode"] == "switch":
        codes = [c.get("rc") for c in commands]
        if len(commands) != 3 or codes[0] != 0 or codes[2] != 0 or not interv.get("network_changed"):
            problems.append("switch commands or return codes are not as designed: %s" % codes)
    elif commands or interv.get("network_changed"):
        problems.append("static run contains a network command")
    stand_desc = run.get("stand", {})
    gateway_ips = set(stand_desc.get("gateway_source_ips", []))
    if strict:
        found, warned = check_run_record(run_dir, run, row, timing)
        problems += found
        result["warnings"] += warned

    streams = {}
    for role in ROLES:
        checked = check_client_log(
            run_dir / ("%s.jsonl" % role), role=role, run_id=run_id,
            strategy=row["strategy"] if role == "probe" else "gateway", t0_ns=t0,
            phase_s=row["probe_phase_s" if role == "probe" else "legitimate_phase_s"],
            timing=timing, allow_test_hooks=allow_test_hooks)
        problems += checked["problems"]
        result["warnings"] += checked["warnings"]
        streams[role] = checked
        try:
            resolutions = read_jsonl(run_dir / ("%s_resolver.jsonl" % role))
        except (OSError, ValueError) as exc:
            problems.append("%s resolver log unreadable: %s" % (role, exc))
            continue
        if strict and checked["header"] and len(checked["slots"]) == timing["slots"] and not checked["problems"]:
            problems += check_strategy(checked, resolutions, row["strategy"] if role == "probe" else "gateway",
                                       stand_desc, "%s.jsonl" % role)
    result["max_deadline_overrun_ns"] = max(s["max_deadline_overrun_ns"] for s in streams.values())
    result["min_ready_before_t0_ns"] = min(
        [s["header"].get("ready_before_t0_ns") for s in streams.values() if s["header"]] or [None],
        key=lambda v: float("inf") if v is None else v)
    result["intervention_start_delay_ns"] = (interv.get("actual_start_mono_ns", 0)
                                             - interv.get("requested_mono_ns", 0))
    if problems:
        return result
    try:
        target = [dict(r, _file=name) for name in ("target_A", "target_B")
                  for r in read_jsonl(run_dir / ("%s.slice.jsonl" % name))]
        gateway = read_jsonl(run_dir / "gateway.slice.jsonl")
    except (OSError, ValueError) as exc:
        problems.append("receiver log unreadable: %s" % exc)
        return result
    for rec in target:
        if rec.get("instance") != rec["_file"][-1]:
            problems.append("target record instance disagrees with its file")
    if strict:
        problems += check_responders(streams, target, row, interv, stand_desc, tolerance_ns)
    resource = [r for r in target if r.get("path") == "/resource" and r.get("status") == 200]
    counters["target_records"] = len(target)
    counters["gateway_records"] = len(gateway)
    gw200 = [g for g in gateway if g.get("status") == 200 and g.get("path") == "/resource"]
    counters["gateway_records_200"] = len(gw200)

    direct, via_gw, gw_wall, not_ok_ports = [], [], [], set()
    for role in ROLES:
        header, footer = streams[role]["header"], streams[role]["footer"]
        low_off, high_off = wall_offsets(header, footer)
        for slot in streams[role]["slots"]:
            if slot["outcome"] != "ok":
                if slot.get("local_port") is not None:
                    not_ok_ports.add((slot["local_ip"], slot["local_port"]))
                continue
            counters["client_ok"] += 1
            low, high = slot["start_mono_ns"] - tolerance_ns, slot["end_mono_ns"] + tolerance_ns
            inst = slot["responder_instance"]
            if header["route"] == "direct":
                counters["client_ok_direct"] += 1
                direct.append((low, high, (inst, slot["local_ip"], slot["local_port"])))
            else:
                counters["client_ok_gateway"] += 1
                via_gw.append((low, high, inst))
                gw_wall.append((low + low_off, high + high_off, inst))
    points = [(r["t_recv_mono_ns"], (r["instance"], r["client_ip"], r["client_port"])) for r in resource]
    pairs, lost_direct, rest = match_points(direct, points)
    counters["direct_ok_matched_target"] = len(pairs)
    rest_points = [(resource[i]["t_recv_mono_ns"], resource[i]["instance"]) for i in rest
                   if resource[i]["client_ip"] in gateway_ips]
    pairs_t, lost_gw_target, _ = match_points(via_gw, rest_points)
    counters["gateway_ok_matched_target"] = len(pairs_t)
    pairs_g, lost_gw_log, lost_g = match_points(
        gw_wall, [(int(round(g["ts"] * NS)), g.get("backend")) for g in gw200])
    counters["gateway_ok_matched_gateway_log"] = len(pairs_g)
    counters["gateway_records_200_unmatched"] = len(lost_g)
    counters["client_ok_unmatched"] = len(lost_direct) + len(set(lost_gw_target) | set(lost_gw_log))
    counters["target_records_unmatched"] = len(resource) - len(pairs) - len(pairs_t)
    counters["target_served_client_not_ok"] = sum(
        (resource[i]["client_ip"], resource[i]["client_port"]) in not_ok_ports for i in rest)
    if counters["client_ok_unmatched"]:
        problems.append("%d successful client actions have no receiver record"
                        % counters["client_ok_unmatched"])
    return result


def verify_series(series_dir: Path, *, tolerance_ns: int = MATCH_TOLERANCE_NS, allow_test_hooks=False) -> dict:
    series_dir = Path(series_dir)
    problems, runs = [], []
    report = {"series_dir": series_dir.name, "evidence_kind": "проверка целостности, не измерение",
              "match_tolerance_ns": tolerance_ns, "problems": problems, "warnings": [],
              "runs": runs, "verdict": "fail"}
    try:
        sums = read_json(series_dir / "SHA256SUMS.json")
        series = read_json(series_dir / "series.json")
        manifest = read_json(series_dir / "manifest.json")
    except (OSError, ValueError) as exc:
        problems.append("series files unreadable: %s" % exc)
        return report
    present = {p.relative_to(series_dir).as_posix() for p in series_dir.rglob("*")
               if p.is_file() and p.name not in DERIVED}
    for name, digest in sums.items():
        if name not in present:
            problems.append("file listed in SHA256SUMS is missing: %s" % name)
        elif sha256_file(series_dir / name) != digest:
            problems.append("checksum mismatch: %s" % name)
    for name in sorted(present - set(sums)):
        problems.append("file not listed in SHA256SUMS: %s" % name)
    timing, kind = series["timing"], series["kind"]
    report.update(kind=kind, planned=manifest["planned"], counts=manifest["counts"])
    rows = manifest["assignments"]
    strict = kind in STRICT_KINDS
    report["run_records_checked_in_full"] = strict
    if strict:
        if allow_test_hooks:
            problems.append("test hooks may not be allowed for a %s series" % kind)
        if (series.get("stand") or {}).get("kind") != "docker":
            problems.append("a %s series must come from the Docker stand" % kind)
        try:
            raw = (series_dir / "protocol.json").read_bytes()
            if sha256_bytes(raw) != PROTOCOL_SHA256:
                problems.append("protocol.json is not the frozen protocol")
            elif timing_from_protocol(json.loads(raw)) != timing:
                problems.append("series timing differs from the protocol")
            plan = json.loads((series_dir / "plan.json").read_bytes())
            if kind == "main" and sha256_file(series_dir / "plan.json") != PLAN_SHA256:
                problems.append("plan.json is not the frozen plan")
            keys = ("run_order", "run_id", "strategy", "mode", "probe_phase_s", "legitimate_phase_s")
            if [[r.get(k) for k in keys] for r in rows] != [[p.get(k) for k in keys] for p in plan]:
                problems.append("manifest assignments differ from plan.json in content or order")
        except (OSError, ValueError, KeyError, StopError) as exc:
            problems.append("protocol or plan check failed: %s" % exc)
    if len(rows) != manifest["planned"] or len({r["run_id"] for r in rows}) != len(rows):
        problems.append("manifest does not list every planned assignment exactly once")
    statuses = [r["status"] for r in rows]
    first_bad = next((i for i, s in enumerate(statuses) if s != "executed"), len(rows))
    if any(s != "not_started" for s in statuses[first_bad + 1:]):
        problems.append("runs were executed after a technical failure")
    # Runs are executed one after another in the order of the manifest.
    span = timing["horizon_ns"] + timing["deadline_ns"]
    done = [r for r in rows if r["status"] == "executed"]
    for prev, cur in zip(done, done[1:]):
        if not (isinstance(prev.get("t0_mono_ns"), int) and isinstance(cur.get("t0_mono_ns"), int)
                and cur["t0_mono_ns"] >= prev["t0_mono_ns"] + span):
            problems.append("%s does not start after the end of %s" % (cur["run_id"], prev["run_id"]))
    total = {}
    for row in rows:
        if row["status"] != "executed":
            continue
        result = verify_run(series_dir, row, timing, tolerance_ns, allow_test_hooks, strict)
        runs.append(result)
        problems += ["%s: %s" % (row["run_id"], p) for p in result["problems"]]
        report["warnings"] += ["%s: %s" % (row["run_id"], w) for w in result["warnings"]]
        for key, value in result["counters"].items():
            total[key] = total.get(key, 0) + value
    report["counters"] = total
    report["executed"] = statuses.count("executed")
    report["max_deadline_overrun_ns"] = max([r.get("max_deadline_overrun_ns", 0) for r in runs] or [0])
    margins = [r["min_ready_before_t0_ns"] for r in runs if r.get("min_ready_before_t0_ns") is not None]
    report["min_ready_before_t0_ns"] = min(margins) if margins else None
    report["max_intervention_start_delay_ns"] = max(
        [r.get("intervention_start_delay_ns", 0) for r in runs] or [0])
    if problems:
        report["verdict"] = "fail"
    elif report["executed"] != manifest["planned"]:
        report["verdict"] = "incomplete"
    else:
        report["verdict"] = "pass"
    return report


# --------------------------------------------------------------------------
# Subcommands that need Docker
# --------------------------------------------------------------------------
def make_stand(evidence: Path, options: dict) -> DockerStand:
    return DockerStand(Runner(evidence / "commands.jsonl"), evidence / "live", options)


def require_snapshot(evidence: Path) -> dict:
    current = source_snapshot()
    saved = read_json(evidence / "source_snapshot.json")
    if saved["combined_sha256"] != current["combined_sha256"]:
        raise StopError("source files changed after 'up'; a new evidence directory is required")
    return current


def capture_environment(stand: DockerStand) -> dict:
    runner = stand.runner

    def text(argv):
        return runner.run(argv, timeout_s=60, purpose="environment")["stdout"].strip()

    env = {"captured_clock_pair": clock_pair(), "host": {
        "platform": platform.platform(), "kernel": platform.release(),
        "machine": platform.machine(), "python": platform.python_version(),
        "cpu_count": os.cpu_count(), "runner_os": os.environ.get("RUNNER_OS"),
        "image_os": os.environ.get("ImageOS"), "image_version": os.environ.get("ImageVersion")}}
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            env["host"]["meminfo_head"] = [next(handle).strip() for _ in range(3)]
    except (OSError, StopIteration):
        env["host"]["meminfo_head"] = None
    env["docker_version"] = json.loads(text(["docker", "version", "--format", "{{json .}}"]))
    env["compose_version"] = text(["docker", "compose", "version"])
    info = json.loads(text(["docker", "info", "--format", "{{json .}}"]))
    env["docker_info"] = {k: info.get(k) for k in (
        "ServerVersion", "KernelVersion", "OperatingSystem", "OSType", "Architecture", "NCPU",
        "MemTotal", "Driver", "CgroupDriver", "CgroupVersion", "DefaultRuntime")}
    env["containers"] = {}
    env["images"] = {}
    for key, name in stand.CONTAINERS.items():
        data = json.loads(text(["docker", "inspect", name]))[0]
        host = data.get("HostConfig", {})
        env["containers"][key] = {
            "name": name, "id": data.get("Id"), "image_id": data.get("Image"),
            "image_ref": data.get("Config", {}).get("Image"),
            "resource_limits": {k: host.get(k) for k in (
                "NanoCpus", "CpuShares", "CpuQuota", "CpuPeriod", "CpusetCpus", "Memory",
                "MemorySwap", "MemoryReservation", "PidsLimit")}}
        image = json.loads(text(["docker", "image", "inspect", data["Image"]]))[0]
        env["images"][data["Image"]] = {"repo_tags": image.get("RepoTags"),
                                        "repo_digests": image.get("RepoDigests"),
                                        "created": image.get("Created")}
    return env


def cmd_up(args) -> int:
    evidence = Path(args.evidence).resolve()
    if ARTICLE_DIR in evidence.parents or evidence == ARTICLE_DIR:
        raise StopError("the evidence directory must be outside %s (it would change the source snapshot)"
                        % ARTICLE_DIR)
    evidence.mkdir(parents=True, exist_ok=False)
    frozen = load_frozen(plan_path=args.plan)
    options = dict(DEFAULT_OPTIONS)
    live = evidence / "live"
    for sub in ("gateway", "target_a", "target_b", "probe", "legit"):
        (live / sub).mkdir(parents=True)
    (evidence / "protocol.json").write_bytes(frozen["protocol_raw"])
    (evidence / "plan.json").write_bytes(frozen["plan_raw"])
    write_json(evidence / "source_snapshot.json", source_snapshot())
    stand = make_stand(evidence, options)
    exists = stand.runner.run(["docker", "network", "inspect", stand.NET], timeout_s=30, check=False)
    if exists["rc"] is None:
        raise StopError("docker is not available: %s" % (exists["os_error"] or "time limit"))
    if exists["rc"] == 0:
        raise StopError("network %s already exists: another laboratory may be running" % stand.NET)
    stand.compose("up", "-d", "--build")
    write_json(evidence / "environment.json", capture_environment(stand))
    commands = []
    stand.reset_to_a(commands)
    state = wait_state(stand, "A", options)
    write_json(evidence / "up.json", {"reset_commands": commands, "state": state,
                                      "protocol_sha256": PROTOCOL_SHA256, "plan_sha256": PLAN_SHA256})
    print("stand is up; state A verified after %d attempt(s)" % state["attempts"])
    return 0


def cmd_down(args) -> int:
    evidence = Path(args.evidence).resolve()
    stand = make_stand(evidence, dict(DEFAULT_OPTIONS))
    logs = evidence / "container_logs"
    logs.mkdir(exist_ok=True)
    for name in stand.CONTAINERS.values():
        rec = stand.runner.run(["docker", "logs", name], timeout_s=60, check=False)
        (logs / (name + ".log")).write_text(rec["stdout"] + rec["stderr"], encoding="utf-8")
    stand.compose("down", "--volumes", "--remove-orphans", timeout_s=300)
    print("stand is down")
    return 0


def log_growth(stand, before: dict) -> dict:
    grown = {}
    for name, path in stand.live_logs().items():
        data = b""
        if path.exists():
            with open(path, "rb") as handle:
                handle.seek(before.get(name, 0))
                data = handle.read()
        grown[name] = [json.loads(line) for line in data.splitlines() if line.strip()]
    return grown


def cmd_preflight(args) -> int:
    evidence = Path(args.evidence).resolve()
    frozen = load_frozen()
    snapshot = require_snapshot(evidence)
    options = dict(DEFAULT_OPTIONS)
    stand = make_stand(evidence, options)
    timing = frozen["timing"]
    checks = {}
    report = {"protocol_id": PROTOCOL_ID, "evidence_kind": "новое измерение (проверка допуска)",
              "source_snapshot_sha256": snapshot["combined_sha256"], "checks": checks,
              "clock_pair": clock_pair()}

    def record(name, ok, **detail):
        checks[name] = dict(detail, verdict="pass" if ok else "fail")
        print("preflight %-34s %s" % (name, checks[name]["verdict"]), flush=True)

    # 1. Common time scale for both client containers.
    for role in ROLES:
        container = stand.CONTAINERS[role]
        stand.runner.run(["docker", "exec", "-d", container, "python", "-B", "/executor/clockprobe.py",
                          "serve", "--port", str(args.clock_port), "--duration-s", "25"],
                         timeout_s=30, purpose="clockprobe")
        samples = clockprobe.measure(stand.ip(role), args.clock_port, args.clock_exchanges)
        result = clockprobe.evaluate(samples, timing["max_clock_uncertainty_ns"])
        record("clock_%s" % role, result["verdict"] == "pass", result=result, samples=samples)

    def state_step(name, instance, commands_fn, also_ip=None):
        before = {n: file_size(p) for n, p in stand.live_logs().items()}
        commands = []
        try:
            commands_fn(commands)
            state = wait_state(stand, instance, options, also_ip)
            ok = True
        except (TechnicalFailure, StopError) as exc:
            state, ok = {"error": str(exc)}, False
        time.sleep(0.5)                 # the receivers write their line after the response
        grown = log_growth(stand, before)
        _, topo = stand.topology()
        ok = ok and topo == stand.expected_topology(instance)
        record(name, ok, commands=commands, state=state, topology=topo)
        return grown, state, ok

    def logs_seen(grown, instance):
        target = grown["target_" + instance]
        return {"gateway_log_backend": any(g.get("backend") == instance and g.get("status") == 200
                                           for g in grown["gateway"]),
                "target_log_from_probe": any(t.get("client_ip") == stand.ip("probe") for t in target),
                "target_log_from_gateway": any(t.get("client_ip") == stand.ip("gateway") for t in target),
                "target_lines": len(target), "gateway_lines": len(grown["gateway"])}

    # 2-5. Return to A, switch to B with the historical mechanism, return to A.
    grown, _, _ = state_step("reset_to_a_first", "A", stand.reset_to_a)
    seen = logs_seen(grown, "A")
    record("logs_record_a", all(v for k, v in seen.items() if not k.endswith("lines")), **seen)
    grown, state, ok_b = state_step("switch_to_b", "B", stand.switch_to_b, also_ip=stand.ip("A"))
    seen = logs_seen(grown, "B")
    record("logs_record_b", all(v for k, v in seen.items() if not k.endswith("lines")), **seen)
    old = [(state.get("last", {}).get(role) or {}).get("also") for role in ROLES] if ok_b else []
    record("old_address_unreachable_after_switch",
           bool(old) and all(o and o.get("outcome") not in (None, "ok") for o in old), outcomes=old)
    state_step("reset_to_a_second", "A", stand.reset_to_a)

    # 6. A failing Docker command must be detected by the wrapper.
    try:
        stand.runner.run(["docker", "network", "inspect", "a1v_absent_network_for_error_check"],
                         timeout_s=30, purpose="error_detection_selftest")
        record("docker_error_detected", False, note="a failing command was not reported")
    except CommandError as exc:
        record("docker_error_detected", True, message=str(exc)[:300])

    # 7. Environment records exist; nothing else runs on this Docker host.
    record("environment_recorded", (evidence / "environment.json").exists())
    names = stand.runner.run(["docker", "ps", "--format", "{{.Names}}"], timeout_s=30)["stdout"].split()
    record("no_other_containers", all(n.startswith("a1v_") for n in names), containers=names)
    report["not_automated"] = [
        "Review of the executor against the protocol by a person.",
        "Absence of other intentional load on the host beyond Docker containers."]
    report["verdict"] = "pass" if all(c["verdict"] == "pass" for c in checks.values()) else "fail"
    write_json(evidence / "preflight.json", report)
    print("preflight verdict: %s" % report["verdict"])
    return 0 if report["verdict"] == "pass" else 2


def finish_series(evidence: Path, kind: str, manifest: dict) -> int:
    series_dir = evidence / kind
    report = verify_series(series_dir)
    write_json(series_dir / "verify.json", report)
    print(json.dumps({"kind": kind, "counts": manifest["counts"], "verify": report["verdict"],
                      "problems": report["problems"][:10]}, ensure_ascii=False, indent=2))
    if manifest["counts"]["executed"] != manifest["planned"]:
        return 3
    return 0 if report["verdict"] == "pass" else 4


def gate(evidence: Path, name: str, key="verdict", **must) -> None:
    path = evidence / name
    data = read_json(path) if path.exists() else {}
    if data.get(key) != "pass":
        raise StopError("gate not passed: %s must exist with %s == 'pass'" % (name, key))
    for field, value in must.items():
        if data.get(field) != value:
            raise StopError("gate not passed: %s has %s == %r, required %r"
                            % (name, field, data.get(field), value))


def cmd_rehearsal(args) -> int:
    evidence = Path(args.evidence).resolve()
    frozen = load_frozen()
    snapshot = require_snapshot(evidence)
    gate(evidence, "preflight.json")
    date = args.date or time.strftime("%Y%m%d", time.gmtime())
    options = dict(DEFAULT_OPTIONS)
    manifest = run_series(make_stand(evidence, options), evidence, "rehearsal",
                          rehearsal_assignments(frozen, date), frozen, options, snapshot=snapshot)
    return finish_series(evidence, "rehearsal", manifest)


def cmd_run_plan(args) -> int:
    evidence = Path(args.evidence).resolve()
    frozen = load_frozen(plan_path=args.plan)
    snapshot = require_snapshot(evidence)
    gate(evidence, "preflight.json")
    gate(evidence, "rehearsal/verify.json", kind="rehearsal", match_tolerance_ns=MATCH_TOLERANCE_NS,
         run_records_checked_in_full=True)
    if read_json(evidence / "rehearsal" / "series.json")["source_snapshot_sha256"] != snapshot["combined_sha256"]:
        raise StopError("the rehearsal was made with a different source snapshot")
    options = dict(DEFAULT_OPTIONS)
    manifest = run_series(make_stand(evidence, options), evidence, "main",
                          frozen["plan"], frozen, options, snapshot=snapshot)
    return finish_series(evidence, "main", manifest)


def cmd_verify(args) -> int:
    series_dir = Path(args.series_dir).resolve()
    report = verify_series(series_dir, tolerance_ns=args.match_tolerance_ms * 1_000_000,
                           allow_test_hooks=args.allow_test_hooks)
    if not args.no_write:
        write_json(series_dir / "verify.json", report)
    brief = {k: report.get(k) for k in ("kind", "planned", "executed", "counts", "counters",
                                        "max_deadline_overrun_ns", "min_ready_before_t0_ns",
                                        "max_intervention_start_delay_ns", "verdict")}
    brief["problems"] = report["problems"][:20]
    brief["warnings"] = len(report.get("warnings", []))
    print(json.dumps(brief, ensure_ascii=False, indent=2))
    return 0 if report["verdict"] == "pass" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    up = sub.add_parser("up", help="create a NEW evidence directory and start the stand")
    up.add_argument("--evidence", required=True)
    up.add_argument("--plan", help="plan.json exported by article1_final_plan.py (fingerprint is checked)")
    down = sub.add_parser("down", help="save container logs and remove the stand")
    down.add_argument("--evidence", required=True)
    pre = sub.add_parser("preflight", help="admission checks of protocol.preflight_gate")
    pre.add_argument("--evidence", required=True)
    pre.add_argument("--clock-port", type=int, default=9123)
    pre.add_argument("--clock-exchanges", type=int, default=200)
    reh = sub.add_parser("rehearsal", help="8 full-length runs outside the main series")
    reh.add_argument("--evidence", required=True)
    reh.add_argument("--date", help="YYYYMMDD for run identifiers (default: UTC today)")
    plan = sub.add_parser("run-plan", help="the 240 planned runs in run_order")
    plan.add_argument("--evidence", required=True)
    plan.add_argument("--plan")
    ver = sub.add_parser("verify", help="offline checks of a series directory")
    ver.add_argument("--series-dir", required=True)
    ver.add_argument("--match-tolerance-ms", type=int, default=5)
    ver.add_argument("--allow-test-hooks", action="store_true")
    ver.add_argument("--no-write", action="store_true")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    handler = {"up": cmd_up, "down": cmd_down, "preflight": cmd_preflight,
               "rehearsal": cmd_rehearsal, "run-plan": cmd_run_plan, "verify": cmd_verify}[args.cmd]
    try:
        return handler(args)
    except StopError as exc:
        print("STOP: %s" % exc, file=sys.stderr)
        return 2
    except FileExistsError as exc:
        print("STOP: the directory already exists and is never reused: %s" % exc, file=sys.stderr)
        return 2
    except TechnicalFailure as exc:
        print("STOP: technical failure: %s" % exc, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
