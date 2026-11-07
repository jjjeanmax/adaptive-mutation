"""Bounded development driver for the fixture-bound V4 client and ledger.

No network activity on import. Live CLI requires a separately root-pinned
reservation, driver/dependencies, own enrollment and CA on Linux UID1000.
The supervisor waits for its isolated worker to exit before reporting success.
Client receipts and driver custody are not server authentication or benign GT.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:sys.path.insert(0, str(HERE))
import normal_load_client_v4 as client

KIND = "root_reserved_bounded_development_client_v4"
ROOT = Path("/home/lab02/.local/state/lab02-development-client-v4")
MAX_LEDGER = 16*1024*1024
PARENT_DEATH_SIGNAL = 9  # Linux SIGKILL; live CLI is Linux-only.
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class DriverError(ValueError):
    def __init__(self, reason):self.reason = reason;super().__init__(reason)


def need(condition, reason):
    if not condition:raise DriverError(reason)


def canonical(value):return client.canonical(value)
def sha(raw):return hashlib.sha256(raw).hexdigest()


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate_driver_member");result[key] = value
        return result
    def invalid(_):raise DriverError("nonfinite_driver_number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def finite(value):
    need(type(value) in (int,float) and math.isfinite(value) and value >= 0, "finite_driver_number_required")
    return float(value)


def pin(value):need(isinstance(value,str) and _SHA.fullmatch(value), "explicit_driver_pin_required");return value


def validate_reservation(value):
    fields = {"schema_version", "kind", "run_id", "driver_sha256", "client_source_sha256", "client_enrollment_path",
              "client_enrollment_raw_sha256", "mode", "requests_per_second", "steady_seconds", "setup_seconds", "drain_seconds", "wall_seconds"} | client.FIXTURE_FIELDS
    need(isinstance(value,dict) and set(value) == fields, "closed_driver_reservation_required")
    need(type(value["schema_version"]) is int and value["schema_version"] == 4 and value["kind"] == KIND, "new_driver_reservation_required")
    client.correlation.identifier(value["run_id"])
    need(Path(client.__file__).resolve() == HERE/"normal_load_client_v4.py" and sha(Path(__file__).read_bytes()) == _MODULE_SHA,
         "driver_or_dependency_import_changed")
    need(value["driver_sha256"] == _MODULE_SHA and value["client_source_sha256"] == client.source_pins(), "separate_driver_dependency_pins_required")
    pin(value["client_enrollment_raw_sha256"])
    client.fixture_provenance(value,value["arm"])
    path = Path(value["client_enrollment_path"])
    need(path.is_absolute() and ".." not in path.parts, "absolute_root_enrollment_path_required")
    setup, drain, wall = [finite(value[key]) for key in ("setup_seconds", "drain_seconds", "wall_seconds")]
    need(1 <= setup <= 30 and .5 <= drain <= 10 and 1 <= wall <= 72, "bounded_driver_deadlines_required")
    mode = value["mode"]
    if mode == "single_anonymous_get":
        need(value["arm"] == "own_success", "error_arm_requires_explicit_measurement_block")
        need(value["requests_per_second"] is None and value["steady_seconds"] is None and setup <= 10 and setup+drain <= wall <= 12,
             "single_probe_bounds_required")
    elif mode == "five_browser_block":
        rate, duration = value["requests_per_second"], finite(value["steady_seconds"])
        need(type(rate) is int and rate in (1,5,20) and 1 <= duration <= 30 and wall >= setup+.5+duration+drain+1,
             "one_bounded_five_browser_block_required")
    else:raise DriverError("explicit_driver_mode_required")
    return strict(canonical(value))


def load_root_inputs(path, *, expected_raw_sha256=None):
    need(os.name == "posix" and os.geteuid() == 1000, "live_driver_requires_Linux_UID1000")
    raw = client._protected(path, owner=0, maximum=16384)
    if expected_raw_sha256 is not None:need(sha(raw) == pin(expected_raw_sha256), "driver_reservation_changed_after_supervision")
    value = validate_reservation(strict(raw))
    # The new wrapper, immutable helper and scheduler are separate root files.
    for source in (Path(__file__), Path(client.__file__), Path(client.load_scheduler().__file__), Path(client.correlation.__file__)):
        client._protected(source.resolve(), owner=0, maximum=1024*1024)
    enrollment_raw = client._protected(value["client_enrollment_path"], owner=0, maximum=16384)
    need(sha(enrollment_raw) == value["client_enrollment_raw_sha256"], "root_client_enrollment_pin_mismatch")
    enrolled = client.validate_enrollment(strict(enrollment_raw))
    client.validate_contract_binding(enrolled,value)
    need(sha(client._protected(client.CA, owner=0, maximum=65536)) == enrolled["ca_sha256"], "root_client_CA_pin_mismatch")
    return value, enrolled, {"reservation_raw_sha256":sha(raw), "client_enrollment_raw_sha256":sha(enrollment_raw),
        "client_enrollment_canonical_sha256":sha(canonical(enrolled)), "driver_sha256":_MODULE_SHA,
        "client_source_sha256":value["client_source_sha256"], "CA_sha256":enrolled["ca_sha256"]}, raw


def _write(path, raw):client._create(Path(path), raw)


class Control:
    """Driver controls stay separate from the correlated request ledger."""
    def __init__(self, path):
        self.path = Path(path);self.previous = None;self.sequence = 0
        self.stream = self.path.open("xb")
    def emit(self, phase, **fields):
        self.sequence += 1
        row = {"schema_version":4, "kind":"bounded_development_driver_control_v4", "sequence":self.sequence,
               "previous_sha256":self.previous, "phase":phase, "wall_ns":time.time_ns(), "monotonic_ns":time.monotonic_ns(), **fields}
        raw = canonical(row)+b"\n";self.stream.write(raw);self.stream.flush();os.fsync(self.stream.fileno());self.previous = sha(raw)
        return row
    def close(self):self.stream.flush();os.fsync(self.stream.fileno());self.stream.close()


def _error(exc):
    reason = getattr(exc,"reason",None)
    return {"error_type":client._safe_error(exc), "reason":reason if isinstance(reason,str) and re.fullmatch(r"[a-z][a-z0-9_]{0,100}",reason) else "worker_failed"}


def _session():
    import requests
    from requests.adapters import HTTPAdapter
    value = requests.Session();value.trust_env = False;value.verify = str(client.CA)
    value.mount("https://",HTTPAdapter(max_retries=0,pool_connections=1,pool_maxsize=1,pool_block=True))
    return value


def _linux_prctl():
    import ctypes
    need(sys.platform.startswith("linux"),"parent_death_guard_requires_Linux")
    return ctypes.CDLL(None,use_errno=True).prctl


def _check_parent_death_guard():
    import ctypes
    observed = ctypes.c_int()
    need(_linux_prctl()(2,ctypes.byref(observed),0,0,0) == 0 and observed.value == PARENT_DEATH_SIGNAL,
         "parent_death_SIGKILL_guard_required")


def _arm_parent_death_guard(expected_parent):
    # Linux man-pages PR_SET_PDEATHSIG(2const): set before data, then recheck
    # PPID to cover a parent that died before the prctl call took effect.
    # https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html
    need(type(expected_parent) is int and expected_parent > 1 and os.getppid() == expected_parent,"actual_supervisor_alive_required")
    need(_linux_prctl()(1,PARENT_DEATH_SIGNAL,0,0,0) == 0,"parent_death_guard_install_failed")
    _check_parent_death_guard()
    need(os.getppid() == expected_parent,"supervisor_died_during_guard_install")


def run_worker_case(reservation, enrollment, pins, run, *, offline_identity=None, session_factory=None, password_provider=None, gate_override=None):
    """Private test seam; production calls supply no identity/transport override."""
    reservation = validate_reservation(reservation);client.validate_enrollment(enrollment);client.validate_contract_binding(enrollment,reservation);run = Path(run)
    control = Control(run/"worker-control-v4.jsonl");journal = None;status = "failed";problem = None;block = None
    initial_threads = {thread.ident for thread in threading.enumerate()}
    started_mono = time.monotonic();setup_deadline = started_mono+reservation["setup_seconds"]
    try:
        if offline_identity is None:_check_parent_death_guard()
        # Probe never opens the private password file. Block uses the scoped
        # own-credential ownership/mode/parser; no password crosses a process arg.
        password = None if reservation["mode"] == "single_anonymous_get" else (password_provider or client._own_password)(enrollment)
        journal = client.Journal(run/"requests-v4.jsonl",enrollment,arm=reservation["arm"],offline_identity=offline_identity)
        metadata_raw = journal.path.with_name("producer-v4.json").read_bytes()
        _write(run/"driver-worker-v4.json",canonical({"schema_version":4,"kind":"bounded_development_driver_worker_v4",
            "driver_sha256":_MODULE_SHA,"input_pins":pins,"mode":reservation["mode"],"run_id":reservation["run_id"],
            "process":journal.metadata["process"],"producer_metadata_raw_sha256":sha(metadata_raw),
            "client_pins_do_not_attest_driver":True,"independent_root_process_FD_custody_required":True,
            "parent_death_SIGKILL_self_checked":offline_identity is None,
            "native_or_server_evidence":False,"benign_or_phase_designation":False})+b"\n")
        control.emit("setup_started",mode=reservation["mode"])
        if reservation["mode"] == "single_anonymous_get":
            with (session_factory or _session)() as session:
                ok, code = client._request(session,"GET","/api/session",journal,block=1,browser=0,phase="measurement",slot=0)
            need(ok and code == 200,"single_anonymous_probe_failed")
        else:
            namespace = client.scheduler_namespace()
            def bounded_gate(directory, block_number):
                remaining = setup_deadline-time.monotonic()
                need(remaining > 0,"setup_deadline_exceeded")
                control.emit("acquisition_gate_entered",remaining_setup_seconds=remaining)
                if gate_override is None:namespace["_gate"](directory,block_number,timeout_s=remaining)
                else:gate_override(directory,block_number)
                need(time.monotonic() <= setup_deadline,"setup_deadline_exceeded")
                control.emit("acquisition_gate_released",steady_seconds=reservation["steady_seconds"],
                    scheduling_lead_seconds=.5,drain_seconds=reservation["drain_seconds"],startup_allowance_seconds=1.)
            block = namespace["run_block"](run,journal,1,reservation["requests_per_second"],password,
                duration_s=reservation["steady_seconds"],session_factory=session_factory,gate=bounded_gate)
        need(not any(thread.is_alive() and thread.ident not in initial_threads for thread in threading.enumerate()), "background_threads_remain")
        control.emit("actions_completed")
        status = "completed"
    except BaseException as exc:problem = _error(exc);control.emit("worker_failed",**problem)
    finally:
        closed_journal = None
        if journal is not None:
            try:closed_journal = journal.close()
            except BaseException as exc:status = "failed";problem = _error(exc)
        result = {"schema_version":4,"kind":"bounded_development_worker_result_v4","status":status,"error":problem,
            "journal_closed_report":closed_journal,"block_report":block,"software_fixture":offline_identity is not None,
            "elapsed_seconds":time.monotonic()-started_mono,"private_credentials_cookies_or_bodies_in_artifacts":False,
            "server_reconciled":False,"benign_or_phase_designation":False,"whole_session_ownership_proved":False}
        control.emit("worker_result",status=status,journal_close_succeeded=closed_journal is not None)
        control.close();_write(run/"worker-result-v4.json",canonical(result)+b"\n")
    return result


def _control_rows(path):
    if not path.exists():return []
    raw = path.read_bytes();need(len(raw) <= 262144,"bounded_driver_control_required")
    rows = [];previous = None
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n"):break
        row = strict(line)
        need(row.get("kind") == "bounded_development_driver_control_v4" and row.get("sequence") == len(rows)+1 and row.get("previous_sha256") == previous,
             "driver_control_chain_changed")
        rows.append(row);previous = sha(line)
    return rows


def _stop_worker(process, *, grace_seconds=1.):
    """Only this freshly created worker/group; never name-based process killing."""
    if os.name == "posix":
        try:os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:pass
    elif process.poll() is None:process.terminate()
    try:process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        else:process.kill()
        try:process.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:return False
    if os.name == "posix":
        try:os.killpg(process.pid,0)
        except ProcessLookupError:return True
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:return True
        return False
    return process.poll() is not None


def wait_bounded_worker(process, run, reservation, *, started_monotonic=None):
    started = time.monotonic() if started_monotonic is None else started_monotonic
    setup_end = started+reservation["setup_seconds"];overall = started+reservation["wall_seconds"]
    reason = None;gate_released = None
    try:
        while process.poll() is None:
            rows = _control_rows(Path(run)/"worker-control-v4.jsonl")
            for row in rows:
                if row["phase"] == "acquisition_gate_released":gate_released = row["monotonic_ns"]/1e9
            now = time.monotonic()
            if now >= overall:reason = "overall_deadline_exceeded";break
            if gate_released is None and now >= setup_end:reason = "setup_deadline_exceeded";break
            if gate_released is not None and now >= gate_released+.5+reservation["steady_seconds"]+reservation["drain_seconds"]+1:
                reason = "steady_or_drain_deadline_exceeded";break
            time.sleep(.02)
    except BaseException:
        _stop_worker(process);raise
    for row in _control_rows(Path(run)/"worker-control-v4.jsonl"):
        if row["phase"] == "acquisition_gate_released":gate_released = row["monotonic_ns"]/1e9
    # A delayed supervisor wakeup must not bless an already exited over-budget
    # worker simply because the loop's next poll observes its return code.
    finished = time.monotonic()
    if reason is None and finished >= overall:reason = "overall_deadline_exceeded"
    if reason is None and gate_released is not None and gate_released >= setup_end:reason = "setup_deadline_exceeded"
    if reason is None and gate_released is None and finished >= setup_end:reason = "setup_deadline_exceeded"
    if reason is None and gate_released is not None and finished >= gate_released+.5+reservation["steady_seconds"]+reservation["drain_seconds"]+1:
        reason = "steady_or_drain_deadline_exceeded"
    cleaned = _stop_worker(process) if reason else True
    if not reason:
        process.wait(timeout=1)
        if os.name == "posix":
            try:os.killpg(process.pid,0)
            except ProcessLookupError:pass
            else:cleaned = _stop_worker(process);reason = "unexpected_remaining_worker_group"
    return {"reason":reason,"returncode":process.returncode,"worker_pid":process.pid,"worker_process_group_id":process.pid if os.name == "posix" else None,"worker_exited":process.poll() is not None,
            "worker_group_cleanup_confirmed":cleaned,"supervised_elapsed_seconds":time.monotonic()-started}


def summarize_ledger(run, reservation):
    run = Path(run);path = run/"requests-v4.jsonl";meta = run/"producer-v4.json"
    if not path.exists() or not meta.exists():return {"available":False,"reason":"no_complete_client_producer"}
    raw = path.read_bytes();metadata_raw = meta.read_bytes()
    need(len(raw) <= MAX_LEDGER and len(metadata_raw) <= 65536,"bounded_finished_client_ledger_required")
    metadata = strict(metadata_raw);previous = sha(metadata_raw);counts = {phase:Counter() for phase in ("warmup","measurement")}
    public_sids = set();rows = 0;slots = set();measurement_times = [];partial = bool(raw and not raw.endswith(b"\n"))
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n"):break
        envelope = strict(line)
        need(set(envelope) == {"schema_version","kind","producer_id","sequence","previous_sha256","request","fixture_provenance"} and envelope["schema_version"] == 4 and envelope["fixture_provenance"] == metadata["fixture_provenance"] == {k:reservation[k] for k in client.FIXTURE_FIELDS} and envelope["kind"] == client.KIND and envelope["producer_id"] == metadata["producer_id"] and envelope["sequence"] == rows+1 and envelope["previous_sha256"] == previous,
             "finished_client_ledger_chain_invalid")
        row = envelope["request"];phase = row.get("phase");need(phase in counts,"client_phase_invalid")
        group = counts[phase];group["recorded_rows"] += 1
        if set(row) == client.SKIP_FIELDS:group[row["result"]] += 1
        else:
            need(set(row) == client.REQUEST_FIELDS,"client_ledger_row_schema_invalid")
            group["invoked"] += 1
            group["headers_callback"] += int(row["response_headers_callback_monotonic_ns"] is not None)
            group["body_complete"] += int(row["body_complete_monotonic_ns"] is not None)
            group["parsed_correlation_headers"] += int(row["response_claim_parse"] == "parsed")
            group["transport_failures"] += int(row["transport_result"] != "response")
            if phase == "measurement":
                observed_times = {"invoked":row["invoke_monotonic_ns"],"headers_callback":row["response_headers_callback_monotonic_ns"],"body_complete":row["body_complete_monotonic_ns"]}
                need(all(value is None or type(value) is int and value >= 0 for value in observed_times.values()),"client_monotonic_timestamp_invalid")
                measurement_times.append(observed_times)
            if row["response_claim"] is not None:
                client.correlation.validate_claim(row["response_claim"]);public_sids.add(row["response_claim"]["server_session_id"])
        if phase == "measurement" and row["slot"] is not None:slots.add(row["slot"])
        rows += 1;previous = sha(line[:-1])
    nominal = 1 if reservation["mode"] == "single_anonymous_get" else math.floor(reservation["requests_per_second"]*reservation["steady_seconds"])
    interval = None;completed = run/"completed-01.json"
    if completed.exists():
        block = strict(completed.read_bytes());duration = (block["finish_monotonic_ns"]-block["start_monotonic_ns"])/1e9
        need(duration > 0 and abs(duration-reservation["steady_seconds"]) <= 1e-6,"reserved_steady_interval_mismatch")
        start,finish = block["start_monotonic_ns"],block["finish_monotonic_ns"]
        in_window = {name:sum(row[name] is not None and start <= row[name] < finish for row in measurement_times) for name in ("invoked","headers_callback","body_complete")}
        drain = {name:sum(row[name] is not None and row[name] >= finish for row in measurement_times) for name in in_window}
        before = {name:sum(row[name] is not None and row[name] < start for row in measurement_times) for name in in_window}
        interval = {"start_monotonic_ns":block["start_monotonic_ns"],"finish_monotonic_ns":block["finish_monotonic_ns"],"seconds":duration,
                    "in_interval_counts":in_window,"drain_counts_after_finish":drain,"before_interval_counts":before,
                    "rates_per_second":{name:in_window[name]/duration for name in in_window},
                    "cohort_totals_are_separate":True,"interval_membership":"each corresponding event monotonic timestamp in[start,finish)"}
    return {"available":True,"complete_rows":rows,"raw_bytes":len(raw),"raw_sha256":sha(raw),"partial_tail":partial,
        "fixture_provenance":metadata["fixture_provenance"],"fixture_or_arm_is_not_model_input_or_GT":True,
        "phase_counts":{phase:dict(group) for phase,group in counts.items()},"nominal_measurement_slots":nominal,
        "recorded_measurement_slots":len(slots),"unrecorded_planned_slots":max(0,nominal-len(slots)),"steady_interval":interval,
        "client_reported_public_SID_count":len(public_sids),"server_records_or_delivery_not_inferred":True,
        "forced_stop_can_omit_an_invoked_inflight_request":True,"prefix_does_not_establish_whole_session_ownership":True,
        "rate_semantics":"recorded client invocation/header/body completions in completed steady interval; not wire-send or server-commit rate"}


def _inventory(run):
    allowed = {"reservation-v4.json","driver-supervisor-v4.json","driver-launch-v4.json","producer-v4.json","requests-v4.jsonl",
               "driver-worker-v4.json","worker-control-v4.jsonl","worker-result-v4.json","worker-preflight-failure-v4.json",
               "ready-01.json","continue-01.json","completed-01.json","supervisor-failure-v4.json"}
    result = {}
    for path in sorted(Path(run).iterdir()):
        need(path.name in allowed,"unexpected_driver_artifact")
        need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_LEDGER,"bounded_regular_driver_artifact_required")
        result[path.name] = {"bytes":path.stat().st_size,"sha256":sha(path.read_bytes())}
    return result


def supervise(path):
    reservation,enrollment,pins,raw = load_root_inputs(path)
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    for parent in (ROOT,*ROOT.parents):
        info = parent.lstat();need(parent.is_dir() and not parent.is_symlink() and info.st_uid in {0,1000} and not info.st_mode&0o022,"private_driver_output_ancestor_required")
    run = ROOT/reservation["run_id"];run.mkdir(mode=0o700);client._sync_directory(ROOT)
    _write(run/"reservation-v4.json",raw)
    supervisor = client.process_identity()
    _write(run/"driver-supervisor-v4.json",canonical({"schema_version":4,"kind":"bounded_development_driver_supervisor_v4",
        "process":supervisor,"input_pins":pins,"supervisor_claim_is_not_root_custody":True})+b"\n")
    supervision_started = time.monotonic();read_fd = write_fd = None;process = None;failure = None
    try:
        read_fd,write_fd = os.pipe()
        command = [sys.executable,"-B",str(Path(__file__).resolve()),"--worker","--reservation",str(Path(path).resolve()),"--run-directory",str(run),"--handshake-fd",str(read_fd)]
        process = subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            pass_fds=(read_fd,),start_new_session=True,cwd=str(HERE),env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
        os.close(read_fd);read_fd = None
        _write(run/"driver-launch-v4.json",canonical({"schema_version":4,"kind":"bounded_development_driver_launch_v4",
            "supervisor_pid":os.getpid(),"worker_pid":process.pid,"isolated_worker_process_group":process.pid,
            "expected_worker_argv":command,"expected_worker_argv_canonical_sha256":sha(canonical(command)),
            "actual_worker_process_identity_in":"producer-v4.json","driver_sha256":_MODULE_SHA,
            "expected_argv_is_not_independent_kernel_custody":True})+b"\n")
        handshake = canonical({"parent_pid":os.getpid(),"parent_start_ticks":supervisor["start_ticks"],"reservation_raw_sha256":pins["reservation_raw_sha256"],"driver_sha256":_MODULE_SHA})
        need(time.monotonic() < supervision_started+reservation["setup_seconds"],"setup_deadline_before_handshake")
        os.write(write_fd,handshake)
        os.close(write_fd);write_fd = None
        supervision = wait_bounded_worker(process,run,reservation,started_monotonic=supervision_started)
        try:worker = strict((run/"worker-result-v4.json").read_bytes()) if (run/"worker-result-v4.json").exists() else None
        except BaseException as exc:worker = {"status":"failed","invalid_worker_result":_error(exc)}
        success = supervision["reason"] is None and supervision["worker_exited"] and supervision["worker_group_cleanup_confirmed"] and supervision["returncode"] == 0 and worker is not None and worker["status"] == "completed"
        try:metrics = summarize_ledger(run,reservation)
        except BaseException as exc:metrics = {"available":False,**_error(exc)};success = False
        result = {"schema_version":4,"kind":"bounded_development_client_result_v4","run_id":reservation["run_id"],"status":"completed" if success else "failed",
            "input_pins":pins,"supervision":supervision,"worker_result":worker,"metrics":metrics,"files":_inventory(run),
            "versioned_driver_and_client_schema_v4":True,"independent_root_process_FD_custody_required":True,
            "source_or_benign_or_phase_evidence":False,"server_reconciliation":"downstream_required","credentials_cookies_or_bodies_persisted":False,
            "whole_session_ownership_proved":False,"forced_stop_can_omit_an_invoked_inflight_request":True,
            "supervision_scope":"post-root-preflight worker launch through worker/group exit; final serialization excluded"}
        _write(run/"driver-result-v4.json",canonical(result)+b"\n")
        return result
    except BaseException as exc:
        failure = _error(exc);raise
    finally:
        for descriptor in (read_fd,write_fd):
            if descriptor is not None:
                try:os.close(descriptor)
                except OSError:pass
        cleanup = None
        if process is not None and process.poll() is None:cleanup = _stop_worker(process)
        if failure is not None:
            try:_write(run/"supervisor-failure-v4.json",canonical({"schema_version":4,"kind":"bounded_development_supervisor_failure_v4",
                "status":"failed","error":failure,"worker_pid":None if process is None else process.pid,
                "worker_exited":process is None or process.poll() is not None,"cleanup_confirmed":cleanup,
                "inflight_client_rows_may_be_missing":True,"whole_session_ownership_proved":False})+b"\n")
            except OSError:pass  # Original storage failure cannot manufacture durability.


def worker_main(args):
    need(args.handshake_fd is not None and args.handshake_fd >= 3 and args.run_directory is not None,"supervised_worker_handshake_required")
    with os.fdopen(args.handshake_fd,"rb") as stream:handshake = strict(stream.read(8193))
    need(set(handshake) == {"parent_pid","parent_start_ticks","reservation_raw_sha256","driver_sha256"} and handshake["parent_pid"] == os.getppid() and handshake["driver_sha256"] == _MODULE_SHA,"actual_supervisor_handshake_required")
    _arm_parent_death_guard(handshake["parent_pid"])
    parent = Path("/proc")/str(os.getppid());ticks = int((parent/"stat").read_text().rsplit(")",1)[1].split()[19])
    need(ticks == handshake["parent_start_ticks"] and (parent/"exe").resolve() == Path(sys.executable).resolve(),"actual_supervisor_epoch_required")
    run = Path(args.run_directory)
    client.correlation.identifier(run.name)
    need(run.resolve(strict=True) == ROOT/run.name and run.stat().st_uid == 1000 and not run.is_symlink(),"actual_supervisor_run_directory_required")
    try:
        reservation,enrollment,pins,_ = load_root_inputs(args.reservation,expected_raw_sha256=handshake["reservation_raw_sha256"])
        need(run.name == reservation["run_id"],"actual_supervisor_run_directory_required")
    except BaseException as exc:
        _write(run/"worker-preflight-failure-v4.json",canonical({"schema_version":4,"kind":"bounded_development_worker_preflight_failure_v4",
            "status":"failed","error":_error(exc),"no_client_request_started":True,"driver_sha256":_MODULE_SHA})+b"\n")
        return 2
    result = run_worker_case(reservation,enrollment,pins,run)
    return 0 if result["status"] == "completed" else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reservation",required=True,type=Path)
    parser.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--run-directory",type=Path,help=argparse.SUPPRESS)
    parser.add_argument("--handshake-fd",type=int,help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.worker:return worker_main(args)
        need(args.run_directory is None and args.handshake_fd is None,"internal_worker_options_require_supervision")
        result = supervise(args.reservation)
        print(json.dumps({"status":result["status"],"run_id":result["run_id"]}),flush=True)
        return 0 if result["status"] == "completed" else 2
    except BaseException as exc:
        print(json.dumps({"status":"failed",**_error(exc)}),flush=True)
        return 2


if __name__ == "__main__":raise SystemExit(main())
