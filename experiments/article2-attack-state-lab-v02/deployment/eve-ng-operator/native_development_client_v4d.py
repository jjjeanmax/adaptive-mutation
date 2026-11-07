"""Prospective owned client: preparation, START barrier and activity clocks.

The original V4 client, native operations, credentials, server lease and clock
support remain unchanged. This controller never provisions or activates a host.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
from pathlib import Path
import re
import secrets
import shlex
import time
import zlib

import native_development_client_v4 as base
from operator_contract import Refused

HERE = Path(__file__).resolve().parent
BASE_SHA = "9e9a4ae7fedaf54d9e6168d514316fd2df964ba50e89eade03a2974cb16da5c4"
PINS = dict(base.PINS)
NativeClientReservationV4d = base.NativeClientReservationV4
TIMER_CONTRACT = {
    "schema_version": 1,
    "kind": "native_owned_phase_timer_contract_v4d",
    "preparation_seconds": 8,
    "waiting_barrier_seconds": 20,
    "activity_seconds_after_validated_START": 25,
    "planned_bootstrap_cleanup_reserve_seconds": 2,
    "external_soft_timeout_seconds": 55,
    "external_kill_grace_seconds": 2,
    "external_hard_bound_seconds": 57,
    "phase_timer": "SIGALRM_ITIMER_REAL",
    "barrier_origin": "after_successful_preparation_before_READY",
    "activity_origin": "after_exact_START_nonce",
    "preparation_timer_origin": "first_guarded_instruction_after_minimum_stdlib_bootstrap",
    "bootstrap_covered_by_external_guard": True,
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


TIMER_CONTRACT_SHA256 = hashlib.sha256(canonical(TIMER_CONTRACT)).hexdigest()


# This SAME source is embedded in the actual USERS wrapper and executed by the
# POSIX deadline tests. Test callbacks do not create native source observations.
PHASE_RUNTIME_SOURCE = r'''
import json,os,pathlib,signal,sys,time
class PhaseDeadlineExpired(TimeoutError):pass
class NativePhaseTimer:
 def __init__(self):
  if not all(hasattr(signal,n)for n in('SIGALRM','ITIMER_REAL','setitimer','getitimer')):raise RuntimeError('native_POSIX_phase_timers_required')
  if signal.getitimer(signal.ITIMER_REAL)!=(0.0,0.0):raise RuntimeError('unexpected_existing_native_alarm')
  self.previous=signal.getsignal(signal.SIGALRM);self.phase=None;self.deadline_ns=None
  signal.signal(signal.SIGALRM,self.expired)
 def expired(self,*_):raise PhaseDeadlineExpired(self.phase)
 def begin(self,phase,seconds):
  signal.setitimer(signal.ITIMER_REAL,0);self.phase=phase
  before=time.monotonic_ns();self.deadline_ns=before+int(seconds*1000000000)
  signal.setitimer(signal.ITIMER_REAL,max(0.000001,(self.deadline_ns-time.monotonic_ns())/1000000000))
  return before,self.deadline_ns
 def remaining(self):
  left=(self.deadline_ns-time.monotonic_ns())/1000000000
  if left<=0:raise PhaseDeadlineExpired(self.phase)
  return left
 def cancel(self):signal.setitimer(signal.ITIMER_REAL,0)
 def close(self):
  self.cancel();signal.signal(signal.SIGALRM,self.previous)
def run_owned_phases(contract,prepare,read_START,activity,emit_ready):
 timer=NativePhaseTimer();state={};prepared=None;records=[];started=False;complete=False;status='error';code=2;error=None
 try:
  state['preparation_started_monotonic_ns'],_=timer.begin('preparation',contract['preparation_seconds'])
  prepared=prepare(timer.remaining);timer.remaining();state['preparation_finished_monotonic_ns']=time.monotonic_ns()
  state['barrier_started_monotonic_ns'],state['barrier_deadline_monotonic_ns']=timer.begin('barrier',contract['waiting_barrier_seconds'])
  emit_ready(prepared,dict(state));accepted=read_START();timer.remaining();state['barrier_finished_monotonic_ns']=time.monotonic_ns()
  if not accepted:status='aborted';code=3
  else:
   state['activity_started_monotonic_ns'],state['activity_deadline_monotonic_ns']=timer.begin('activity',contract['activity_seconds_after_validated_START']);started=True
   records=activity();timer.remaining();state['activity_finished_monotonic_ns']=time.monotonic_ns();complete=True;status='completed';code=0
 except PhaseDeadlineExpired as exc:status='timeout';code=124;error=type(exc).__name__
 except BaseException as exc:status='error';code=2;error=type(exc).__name__
 finally:
  phase=timer.phase;timer.close();state['control_finished_monotonic_ns']=time.monotonic_ns()
 return {'status':status,'exit_code':code,'phase':phase,'error_type':error,'activity_started':started,'activity_complete':complete,'records':records,'phase_times_monotonic_ns':state,'prepared_control':prepared}
'''


def _frozen_parts():
    path = HERE / "native_development_client_v4.py"
    if (Path(base.__file__).resolve() != path or
            hashlib.sha256(path.read_bytes()).hexdigest() != BASE_SHA):
        raise Refused("original_native_V4_client_changed")
    tree = ast.parse(path.read_bytes())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "NativeDevelopmentClientV4")
    start = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "start")
    assignment = next(n for n in ast.walk(start) if isinstance(n, ast.Assign) and
                      any(isinstance(t, ast.Name) and t.id == "program" for t in n.targets))
    original = ast.literal_eval(assignment.value)
    before, rest = original.split("proc=pathlib.Path('/proc/self');", 1)
    identity, _ = rest.split("print(json.dumps(", 1)
    ready = next(n for n in ast.parse(original).body if isinstance(n, ast.Expr) and
                 isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name) and n.value.func.id == "print")
    ready_dict = ast.get_source_segment(original, ready.value.args[0].args[0])
    before = before.replace("'-pubkey','-noout'])", "'-pubkey','-noout'],timeout=remaining())")
    before = before.replace("input=pub)", "input=pub,timeout=remaining())")
    if before.count("timeout=remaining()") != 2:
        raise Refused("frozen_credential_subprocess_boundaries_changed")
    return before, "proc=pathlib.Path('/proc/self');" + identity, ready_dict


def build_client_program(reservation, boot_id, nonce):
    """Closed public wrapper; key bodies stay exclusively on USERS."""
    reservation.validate()
    if not isinstance(nonce, str) or not re.fullmatch("[a-f0-9]{32}", nonce):
        raise Refused("bounded_owned_nonce_required")
    prepare, identity, ready_dict = _frozen_parts()
    values = {
        "CODE": reservation.code_directory, "CREDENTIALS": reservation.credentials_directory,
        "PINS": PINS, "BOOT": boot_id, "NONCE": nonce, "ACTIONS": list(reservation.actions),
        "CERT_DER_SHA": reservation.certificate_DER_sha256, "SPKI_SHA": reservation.public_key_sha256,
        "INTERVAL_SECONDS": reservation.interval_seconds, "ACTOR_ID": reservation.actor_id,
        "PRINCIPAL": reservation.principal, "TIMERS": TIMER_CONTRACT,
        "TIMERS_SHA": TIMER_CONTRACT_SHA256,
    }
    program = "\n".join(name + "=" + repr(value) for name, value in values.items()) + "\n"
    program += PHASE_RUNTIME_SOURCE + "\ndef prepare(remaining):\n"
    program += "\n".join(" " + line for line in (prepare + identity).splitlines()) + "\n"
    program += " return " + ready_dict + "\n"
    program += r'''
def emit_ready(control,phases):
 value=dict(control,kind='native_V4d_private_client_ready',timer_contract=TIMERS,timer_contract_sha256=TIMERS_SHA,native_phase_times_monotonic_ns=phases)
 print(json.dumps(value),flush=True)
def await_START():return sys.stdin.readline(128).strip()=='START '+NONCE
def activity():
 sys.dont_write_bytecode=True;sys.path.insert(0,str(pathlib.Path(CODE)));import native_client_v3
 return native_client_v3.run('10.10.20.10',pathlib.Path(CREDENTIALS),ACTIONS,interval_seconds=INTERVAL_SECONDS)
def minimal_control():
 proc=pathlib.Path('/proc/self');ticks=int((proc/'stat').read_text().rsplit(')',1)[1].split()[19])
 return {'nonce':NONCE,'pid':os.getpid(),'start_ticks':ticks,'process_group_id':os.getpgrp(),'boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'uid':os.geteuid(),'actor_id':ACTOR_ID,'principal':PRINCIPAL,'identity_attestation_complete':False}
try:out=run_owned_phases(TIMERS,prepare,await_START,activity,emit_ready)
except BaseException as exc:out={'status':'error','exit_code':2,'phase':'bootstrap','error_type':type(exc).__name__,'activity_started':False,'activity_complete':False,'records':[],'phase_times_monotonic_ns':{},'prepared_control':None}
out.update(kind='native_V4d_private_client_finished',nonce=NONCE,timer_contract=TIMERS,timer_contract_sha256=TIMERS_SHA,control_identity=out.pop('prepared_control')or minimal_control(),native_evidence=False,ground_truth=False,private_key_bytes_hash_or_bodies_exported=False)
print(json.dumps(out),flush=True)
raise SystemExit(out['exit_code'])
'''
    compile(program, "<root-pinned-native_V4d-client-wrapper>", "exec")
    return program


class NativeDevelopmentClientV4d(base.NativeDevelopmentClientV4):
    """Uses the original route, lifecycle, credential and four-clock guards."""
    def _adopt_identity(self, value, *, full):
        r = self.reservation
        if (not isinstance(value, dict) or value.get("nonce") != self.nonce or
                value.get("uid") != 1000 or type(value.get("uid")) is not int or
                value.get("boot_id") != self.boot or value.get("actor_id") != r.actor_id or
                value.get("principal") != r.principal or
                any(type(value.get(k)) is not int or value[k] <= 0 for k in ("pid", "start_ticks", "process_group_id"))):
            raise Refused("native_V4d_owned_identity_invalid")
        if full and (value.get("source_sha256") != PINS or value.get("certificate_DER_sha256") != r.certificate_DER_sha256 or
                     any(not isinstance(value.get(k), str) or not re.fullmatch("[a-f0-9]{64}", value[k])
                         for k in ("executable_sha256", "argv_sha256"))):
            raise Refused("native_V4d_ready_attestation_invalid")
        incoming = (value["pid"], value["start_ticks"], value["process_group_id"])
        if self.client_pid is not None and incoming != (self.client_pid, self.client_start_ticks, self.client_pgid):
            raise Refused("native_V4d_owned_identity_graft")
        self.client_pid, self.client_start_ticks, self.client_pgid = incoming

    def start(self):
        if self.started:
            raise Refused("native_V4d_client_may_start_only_once")
        self.same_process()
        self.nonce = secrets.token_hex(16)
        program = build_client_program(self.reservation, self.boot, self.nonce)
        self.wrapper_sha256 = hashlib.sha256(program.encode()).hexdigest()
        encoded = base64.b64encode(zlib.compress(program.encode(), 9)).decode()
        chunks = "\n".join(repr(encoded[n:n+512]) for n in range(0, len(encoded), 512))
        execute = "import base64,zlib;exec(compile(zlib.decompress(base64.b64decode((\n" + chunks + "\n))),'<root-pinned-native_V4d-client-wrapper>','exec'))"
        self.start_marker = "__native_V4d_USERS_" + self.nonce + "_BEGIN__"
        self.end_marker = "__native_V4d_USERS_" + self.nonce + "_END__"
        command = "/usr/bin/setsid --wait /usr/bin/timeout --signal=TERM --kill-after=2 55s /usr/bin/python3 -B -c " + shlex.quote(execute)
        frame = "{ printf '\\n%s\\n' " + shlex.quote(self.start_marker) + "; " + command + "; _d0_rc=$?; printf '\\n%s:%s\\n' " + shlex.quote(self.end_marker) + ' "$_d0_rc"; }\n'
        if len(frame.encode()) > 16384 or any(len(line.encode()) > 3500 for line in frame.splitlines()):
            raise Refused("native_V4d_public_wrapper_TTY_budget")
        self._cached_footer = None; self.last_outcome = None
        self.abort_sent = False; self.barrier_open = False
        self.launch_reference_epoch = self.wall_ns()/1e9
        self.launch_monotonic = time.monotonic()
        self.channel.sendall(frame.encode("ascii")); self.started = True
        ending = re.compile(r"(?:^|\n)" + re.escape(self.end_marker) + r":([0-9]{1,3})(?:\n|$)")
        first = {}
        def observed(text):
            values = []
            for line in text.split("\n")[:-1]:
                if line.startswith("{"):
                    try: value = json.loads(line)
                    except ValueError: continue
                    values.append(value)
                    if (value.get("kind") == "native_V4d_private_client_ready" and value.get("nonce") == self.nonce):
                        if not first: first.update(received=self.wall_ns()/1e9)
                        return "ready", value
            end = ending.search(text)
            if end: return "ended", (int(end[1]), values)
            return None
        kind, value = self.console.read_until(observed, TIMER_CONTRACT["preparation_seconds"] + 2)
        if kind == "ended":
            self._cached_footer = value
            report = next((v for v in value[1] if v.get("kind") == "native_V4d_private_client_finished"), None)
            if report is not None: self._adopt_identity(report["control_identity"], full=False)
            self.finish()
            raise Refused("native_V4d_client_ended_before_READY")
        self._adopt_identity(value, full=True)
        # An attested READY proves which owned process is waiting. Even a
        # rejected timing declaration must receive only its own ABORT nonce.
        self.barrier_open = True
        phases = value.get("native_phase_times_monotonic_ns", {})
        keys = ("preparation_started_monotonic_ns", "preparation_finished_monotonic_ns", "barrier_started_monotonic_ns", "barrier_deadline_monotonic_ns")
        if (value.get("timer_contract") != TIMER_CONTRACT or value.get("timer_contract_sha256") != TIMER_CONTRACT_SHA256 or
                set(phases) != set(keys) or any(type(phases[k]) is not int or phases[k] < 0 for k in keys) or
                list(phases[k] for k in keys) != sorted(phases[k] for k in keys) or
                phases[keys[1]]-phases[keys[0]] > 8_000_000_000 or
                phases[keys[3]]-phases[keys[2]] != 20_000_000_000):
            self.abort_barrier()
            raise Refused("native_V4d_actual_phase_contract_invalid")
        self.barrier_start_reference_interval_lower_epoch = self.launch_reference_epoch
        self.barrier_start_reference_interval_upper_epoch = first["received"]
        self.same_process()
        return {"control": value, "wrapper_source_sha256": self.wrapper_sha256,
            "launch_reference_epoch": self.launch_reference_epoch, "external_wall_seconds": 55,
            "timer_contract": dict(TIMER_CONTRACT), "timer_contract_sha256": TIMER_CONTRACT_SHA256,
            "native_phase_times_monotonic_ns": phases,
            "barrier_start_reference_interval_lower_epoch": self.barrier_start_reference_interval_lower_epoch,
            "barrier_start_reference_interval_upper_epoch": self.barrier_start_reference_interval_upper_epoch,
            "barrier_reference_bracket_method": "launch_before_barrier_before_attested_READY_first_receipt",
            "not_actual_root_PID_FD_or_benign_attestation": True}

    def _barrier_remaining(self):
        # A backwards reference-wall step must never extend the owned START
        # window. Both clocks use the earlier launch as a conservative origin.
        return min(
            TIMER_CONTRACT["waiting_barrier_seconds"] - (self.wall_ns()/1e9 - self.barrier_start_reference_interval_lower_epoch),
            TIMER_CONTRACT["waiting_barrier_seconds"] - (time.monotonic() - self.launch_monotonic))

    def release(self, ready):
        r = self.reservation
        if (not isinstance(ready, dict) or ready.get("kind") != "NATIVE_DEVELOPMENT_V4_READY" or
                ready.get("run_id") != r.run_id or ready.get("component_id") != r.component_id or
                ready.get("source_receipt_sha256") != r.source_receipt_sha256):
            raise Refused("exact_genuine_native_READY_required")
        if ready.get("client_wall_seconds") != 25 or ready["last_scheduled_capture_epoch"] - self.wall_ns()/1e9 < 30:
            raise Refused("native_CAPTURE_horizon_insufficient")
        if not self.started or self.finished or self.released or not self.barrier_open:
            raise Refused("native_V4d_barrier_not_open")
        if self._barrier_remaining() < 6:
            self.abort_barrier(); raise Refused("native_V4d_initial_barrier_margin_insufficient")
        self.same_process()
        if self._barrier_remaining() < 1:
            self.abort_barrier(); raise Refused("native_V4d_final_START_margin_insufficient")
        self.release_reference_epoch = self.wall_ns()/1e9
        self.release_monotonic = time.monotonic()
        self.channel.sendall(("START " + self.nonce + "\n").encode("ascii"))
        self.released = True; self.barrier_open = False
        return {"kind": "native_V4d_client_START_control_sent", "reference_epoch": self.release_reference_epoch,
            "activity_timer_begins_after_actual_validated_START": True, "source_evidence": False}

    def finish(self):
        if not self.started or self.finished:
            raise Refused("native_V4d_finish_lifecycle_invalid")
        end = re.compile(r"(?:^|\n)" + re.escape(self.end_marker) + r":([0-9]{1,3})(?:\n|$)")
        def done(text):
            match = end.search(text)
            if not match: return None
            values = []
            for line in text[:match.start()].splitlines():
                if line.startswith("{"):
                    try: values.append(json.loads(line))
                    except ValueError: pass
            return int(match[1]), values
        if self._cached_footer is None:
            if self.abort_sent: budget = 5.0
            elif self.released: budget = max(2.0, 29 - (time.monotonic() - self.release_monotonic))
            else: budget = min(5.0, max(2.0, 59 - (time.monotonic() - self.launch_monotonic)))
            self._cached_footer = self.console.read_until(done, budget)
        code, values = self._cached_footer
        report = next((v for v in values if v.get("kind") == "native_V4d_private_client_finished"), None)
        if (not isinstance(report, dict) or report.get("nonce") != self.nonce or
                report.get("timer_contract") != TIMER_CONTRACT or report.get("timer_contract_sha256") != TIMER_CONTRACT_SHA256):
            raise Refused("native_V4d_final_report_not_bound")
        self._adopt_identity(report["control_identity"], full=False)
        self.same_process()
        check = "import json,pathlib;members=[]\nfor p in pathlib.Path('/proc').iterdir():\n if not p.name.isdigit():continue\n try:\n  f=(p/'stat').read_text().rsplit(')',1)[1].split()\n  if int(f[2])==" + str(self.client_pgid) + ":members.append({'pid':int(p.name),'start_ticks':int(f[19])})\n except(FileNotFoundError,ProcessLookupError):continue\nprint(json.dumps({'owned_group_members':members}))"
        exited = self.console._fixed_frame("/usr/bin/python3 -B -c " + shlex.quote(check))
        if exited != {"owned_group_members": []}:
            raise Refused("native_V4d_owned_group_exit_unresolved")
        self.finished = True
        records = report.get("records")
        expected = ["open_session", *self.reservation.actions]
        valid_records = isinstance(records, list) and len(records) == len(expected) and all(
            isinstance(v, dict) and v.get("operation") == name and v.get("result") == "success"
            for v, name in zip(records, expected))
        complete = bool(self.released and code == 0 and report.get("status") == "completed" and report.get("activity_started") is True and
                        report.get("activity_complete") is True and valid_records)
        self.last_outcome = {"kind": "native_V4d_client_control_outcome", "exit_code": code, "control": report,
            "activity_started": report.get("activity_started") is True, "activity_complete": complete,
            "complete": complete, "owned_exit_verified": True, "client_group_exit_metadata": exited,
            "finished_reference_epoch": self.wall_ns()/1e9, "wrapper_source_sha256": self.wrapper_sha256,
            "timer_contract": dict(TIMER_CONTRACT), "timer_contract_sha256": TIMER_CONTRACT_SHA256,
            "native_evidence": False, "ground_truth": False}
        return self.last_outcome

    def abort_barrier(self):
        if self.started and not self.released and not self.finished and self.barrier_open and not self.abort_sent:
            if time.monotonic() - self.launch_monotonic >= TIMER_CONTRACT["waiting_barrier_seconds"]:
                return {"kind": "native_V4d_lower_barrier_deadline_elapsed_no_token_sent",
                    "foreign_processes_touched": False, "actual_owned_exit_still_requires_finish": True,
                    "external_hard_bound_seconds": 57}
            self.channel.sendall(("ABORT " + self.nonce + "\n").encode("ascii")); self.abort_sent = True
            return {"kind": "native_V4d_owned_barrier_ABORT_sent", "foreign_processes_touched": False,
                "actual_owned_exit_still_requires_finish": True, "external_hard_bound_seconds": 57}
        return {"kind": "native_V4d_no_additional_ABORT_sent", "foreign_processes_touched": False,
            "actual_owned_exit_still_requires_finish": not self.finished, "external_hard_bound_seconds": 57}
