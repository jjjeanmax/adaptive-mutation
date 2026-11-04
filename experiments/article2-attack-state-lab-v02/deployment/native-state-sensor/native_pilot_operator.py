"""One approved actual native pilot. No labels, credential files or metric claims.

Only the new operator module and a sanitized public receipt live in Git.
Raw target captures and independent operator/control/clock journals stay on F:.
Uses existing pinned Windows->SOC->producer SSH and the existing USERS helper.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
PINS = Path(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts")
EVE_PINS = Path(r"F:\Recherche\EVE-NG\bootstrap\known_hosts")
KEY = Path(r"C:\Users\prizrak\.ssh\lab02-eve-management")
RAW_BASE = Path(r"F:\Recherche\EVE-NG\captures")
CONTROL_BASE = Path(r"F:\Recherche\EVE-NG\operator-journal")
TARGETS = {"DMZ": "10.10.40.4", "INTERNAL": "10.10.40.5"}
SOURCE_NAMES = ("contract.py", "service.py", "evidence.py", "collector.py")
CAPTURE_NAMES = {"raw-capture.json", "journal.jsonl", "audit.log", "enrollment.json"}
MAX_FILE = 32 * 1024 * 1024
CAPTURE_SECONDS = 14
RTT_BUDGET_S = .25
INSTALL_HISTORY = HERE / "validation/native-source-install-20261104T174421Z.json"
SERVICE_HISTORY = HERE / "validation/native-service-two-fix-update-20261104T180822Z.json"
# These two reviewed repository receipts are text: only CRLF->LF is normalized
# for the fixed approval pin. No raw capture/fact/clock artifact is normalized.
INSTALL_HISTORY_LF_SHA = "bb1239b79d3b02fe623a9ae3da9d2bd3d3090e90283885c035cc22eb5fab38b3"
SERVICE_HISTORY_LF_SHA = "d42ea570b820a10ba43e4980fdc110a742a536bd54de883961b64d869681b410"
INITIAL_SOURCE_MATRIX = {
    "contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653",
    "service.py": "4373cde145fd2f45e7f1bed0e921cab3528bf0d7fac362b8e2155a632c876337",
    "evidence.py": "e6dcc065b37c256f804095269d586a827cfd59e480ebd072c1a31c3a56df8cfb",
    "collector.py": "d8c3b3f600c2b613373527a4f63c34993d4956fe03afd067830b3f861d7b0a57"}
APPROVED_LIVE_SOURCE_MATRIX = {**INITIAL_SOURCE_MATRIX,
    "service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef"}

CLOCK_LOOP = r'''
import json,sys,time
from pathlib import Path
print(json.dumps({"status":"clock_loop_ready"}),flush=True)
for count,line in enumerate(sys.stdin):
 if count>=64:raise SystemExit(1)
 p=json.loads(line)
 if p=={"stop":True}:break
 if set(p)!={"query_id"} or type(p["query_id"]) is not int:raise SystemExit(2)
 boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
 native=time.time();mono=time.monotonic_ns()
 print(json.dumps({"query_id":p["query_id"],"native_epoch":native,"native_monotonic_ns":mono,"boot_id":boot}),flush=True)
'''

CHECK_SOURCE = r'''
import hashlib,json,os,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin);asset=p["asset"]
if os.uname().nodename!=asset:raise ValueError("native pilot wrong asset")
if set(p["source_sha256"])!={"contract.py","service.py","evidence.py","collector.py"}:raise ValueError("native pilot source inventory differs")
observed={name:hashlib.sha256((Path("/opt/lab02/native-state-sensor")/name).read_bytes()).hexdigest() for name in p["source_sha256"]}
if observed!=p["source_sha256"]:raise ValueError("native pilot source changed before stimulus")
unit=subprocess.run(["/usr/bin/systemctl","show","lab02-data-agent.service","--property=ActiveState,SubState,MainPID,UnitFileState"],check=True,capture_output=True,text=True).stdout
if "ActiveState=active\n" not in unit or "SubState=running\n" not in unit or "UnitFileState=disabled\n" not in unit:raise ValueError("native pilot listener not running disabled")
print(json.dumps({"asset_id":asset,"source_sha256":observed,"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"unit":unit}))
'''

CAPTURE_METADATA = r'''
import hashlib,json,os,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path(p["root"])
if not re.fullmatch(r"/root/lab02-native-capture-\d{8}T\d{6}Z-(dmz|internal)",str(root)) or root.resolve()!=root or root.is_symlink():raise ValueError("capture path outside fixed scope")
s=root.stat()
if s.st_uid!=0 or s.st_mode&0o077:raise ValueError("native capture root not private root-owned")
expected={"raw-capture.json","journal.jsonl","audit.log","enrollment.json"}
if {v.name for v in root.iterdir()}!=expected:raise ValueError("unexpected native capture inventory")
files={}
for name in sorted(expected):
 path=root/name;s=path.lstat()
 if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o077 or s.st_size>33554432:raise ValueError("native capture ownership/type/size mismatch")
 content=path.read_bytes();files[name]={"bytes":len(content),"sha256":hashlib.sha256(content).hexdigest(),"uid":s.st_uid,"mode":oct(stat.S_IMODE(s.st_mode))}
manifest=json.loads((root/"raw-capture.json").read_bytes())
if manifest["asset_id"]!=p["asset"] or manifest["boot_id"]!=p["boot_id"]:raise ValueError("native capture producer/boot mismatch")
if {item["path"] for item in manifest["artifacts"]}!={"journal.jsonl","audit.log","enrollment.json"}:raise ValueError("native source manifest inventory mismatch")
for item in manifest["artifacts"]:
 if item["bytes"]!=files[item["path"]]["bytes"] or item["sha256"]!=files[item["path"]]["sha256"]:raise ValueError("native manifest bytes/hash mismatch")
print(json.dumps({"root":str(root),"files":files,"manifest":manifest}))
'''

FETCH_ONE = r'''
import base64,hashlib,json,re,stat,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path(p["root"]);name=p["name"]
if not re.fullmatch(r"/root/lab02-native-capture-\d{8}T\d{6}Z-(dmz|internal)",str(root)) or root.resolve()!=root or name not in {"raw-capture.json","journal.jsonl","audit.log","enrollment.json"}:raise ValueError("native read scope mismatch")
path=root/name;s=path.lstat()
if path.is_symlink() or not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o077 or s.st_size>33554432:raise ValueError("native read ownership changed")
raw=path.read_bytes()
if hashlib.sha256(raw).hexdigest()!=p["sha256"] or len(raw)!=p["bytes"]:raise ValueError("native file changed after independent source validation")
sys.stdout.buffer.write(base64.b64encode(raw));sys.stdout.buffer.flush()
'''


def imported(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def approved_live_source_matrix(install_path: Path = INSTALL_HISTORY,
                                service_path: Path = SERVICE_HISTORY) -> tuple[dict, dict]:
    """Exactly the reviewed installed producer/capture release, not mapper HEAD."""
    receipts = []
    history_pins = {}
    for kind, path, expected in (("initial_install", install_path, INSTALL_HISTORY_LF_SHA),
                                 ("service_only_update", service_path, SERVICE_HISTORY_LF_SHA)):
        raw = path.read_bytes()
        if len(raw) > 1024 * 1024 or hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != expected:
            raise ValueError("unreviewed_native_live_source_history")
        receipts.append(json.loads(raw))
        history_pins[kind] = {"path": str(path), "approved_lf_sha256": expected,
                              "actual_file_sha256": hashlib.sha256(raw).hexdigest()}
    initial, update = receipts
    if ({name: initial["source_sha256"].get(name) for name in SOURCE_NAMES} != INITIAL_SOURCE_MATRIX
            or set(initial["targets"]) != set(TARGETS) or set(update["targets"]) != set(TARGETS)
            or update.get("old_service_sha256") != INITIAL_SOURCE_MATRIX["service.py"]
            or update.get("new_service_sha256") != APPROVED_LIVE_SOURCE_MATRIX["service.py"]
            or update.get("original_install_manifest_preserved") is not True or update.get("ca_rotated") is not False):
        raise ValueError("native_live_source_release_not_exactly_reviewed")
    for asset in TARGETS:
        version = update["targets"][asset]
        if (version.get("status") != "owned_service_only_updated_and_restarted_disabled"
                or version["before"]["service_sha256"] != INITIAL_SOURCE_MATRIX["service.py"]
                or version["after"]["service_sha256"] != APPROVED_LIVE_SOURCE_MATRIX["service.py"]
                or version["version"]["old_service_sha256"] != INITIAL_SOURCE_MATRIX["service.py"]
                or version["version"]["new_service_sha256"] != APPROVED_LIVE_SOURCE_MATRIX["service.py"]
                or version["version"]["original_role_install_manifest_sha256"] != initial["targets"][asset]["reviewed_manifest_sha256"]
                or version["version"].get("original_manifest_preserved") is not True):
            raise ValueError("native_live_source_role_lineage_mismatch")
    return dict(APPROVED_LIVE_SOURCE_MATRIX), history_pins


def verify_live_source_result(asset: str, result: dict, expected: dict) -> None:
    if (asset not in TARGETS or result.get("asset_id") != asset
            or set(expected) != set(SOURCE_NAMES) or expected != APPROVED_LIVE_SOURCE_MATRIX
            or result.get("source_sha256") != expected):
        raise ValueError("unknown_live_native_source_before_traffic")


def pinned_client():
    import paramiko
    result = paramiko.SSHClient()
    result.load_host_keys(str(PINS))
    result.set_missing_host_key_policy(paramiko.RejectPolicy())
    return result


def root_command(guest, source: str, data=None, maximum=262144):
    command = shlex.join(["sudo", "-n", "/usr/bin/python3", "-B", "-u", "-c", source])
    stdin, stdout, stderr = guest.exec_command(command, timeout=15)
    if data is not None:
        stdin.write(json.dumps(data)); stdin.channel.shutdown_write()
    raw, error = stdout.read(maximum + 1), stderr.read(16384)
    code = stdout.channel.recv_exit_status()
    if code or error or len(raw) > maximum:
        raise RuntimeError("native_fixed_read_failed")
    return raw


class ClockChannel:
    def __init__(self, guest, wall_ns):
        self.wall_ns = wall_ns
        self.stdin, self.stdout, self.stderr = guest.exec_command(
            shlex.join(["sudo", "-n", "/usr/bin/python3", "-B", "-u", "-c", CLOCK_LOOP]), timeout=5)
        self.stdout.channel.settimeout(3)
        ready = json.loads(self.stdout.readline(4096))
        if ready != {"status": "clock_loop_ready"}:
            raise RuntimeError("clock_loop_not_ready")
        self.query_id = 0

    def sample(self, phase: str) -> dict:
        self.query_id += 1
        before = self.wall_ns() / 1e9
        io_error = None
        try:
            self.stdin.write(json.dumps({"query_id": self.query_id}) + "\n"); self.stdin.flush()
            raw = self.stdout.readline(4096)
        except Exception as error:
            raw = b""
            io_error = type(error).__name__
        after = self.wall_ns() / 1e9
        row = {"phase": phase, "query_id": self.query_id, "reference_before_epoch": before,
               "reference_after_epoch": after, "rtt_s": after - before}
        if io_error is not None:
            row.update(accepted=False, refusal="clock_query_io", error_class=io_error)
            return row
        try:
            native = json.loads(raw)
            row["native"] = native
            row["accepted"] = (native["query_id"] == self.query_id and 0 <= after - before <= RTT_BUDGET_S)
            if not row["accepted"]:
                row["refusal"] = "clock_query_id_or_rtt_budget"
        except (ValueError, KeyError, TypeError):
            row.update(accepted=False, refusal="clock_reply_schema")
        return row

    def close(self):
        try:
            self.stdin.write('{"stop":true}\n'); self.stdin.flush(); self.stdin.close()
        except Exception:
            pass
        self.stdout.channel.close()


def run(password_env: str = "LAB02_EVE_OPERATOR_PASSWORD") -> Path:
    import paramiko
    if password_env != "LAB02_EVE_OPERATOR_PASSWORD" or not os.environ.get(password_env):
        raise ValueError("required_ephemeral_operator_auth_missing")
    operator_dir = LAB / "deployment/eve-ng-operator"
    sys.path.insert(0, str(operator_dir))
    helper = imported("native_pilot_users_helper", operator_dir / "stage_native_client_console.py")
    clocks = imported("native_pilot_clock_reference", LAB / "deployment/corporate-services/capture_observations.py")
    evidence = imported("native_pilot_evidence_check", HERE / "evidence.py")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_root = RAW_BASE / ("native-pilot-" + timestamp)
    control_root = CONTROL_BASE / ("native-pilot-" + timestamp)
    raw_root.mkdir(parents=True, exist_ok=False)
    control_root.mkdir(parents=True, exist_ok=False)
    receipt_path = HERE / "validation" / ("native-pilot-" + timestamp + ".json")
    report = {"schema_version": 1, "kind": "actual_native_raw_pilot_not_classifier_evaluation",
              "timestamp_utc": timestamp, "phase": "freeze_source_plan", "status": "in_progress",
              "capture_seconds": CAPTURE_SECONDS, "clock_rtt_budget_s": RTT_BUDGET_S,
              "raw_capture_root": str(raw_root), "operator_journal_root": str(control_root),
              "stimulus_attempted": False, "native_action_success_claimed": False, "metrics_claimed": False,
              "raw_control_is_native_evidence": False, "targets": {}}
    def public():
        receipt_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    public()
    try:
        source_sha, source_history = approved_live_source_matrix()
    except Exception as error:
        report.update(status="failed_preserved", failed_phase="freeze_source_plan", error_class=type(error).__name__)
        public()
        return receipt_path
    installed_actor = json.loads((operator_dir / "validation/native-client-stage-20261104.json").read_text())
    plan = {"schema_version": 1, "source_sha256": source_sha,
            "live_producer_capture_source_sha256": source_sha,
            "live_source_history": source_history,
            "offline_converter_source_sha256": {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                                                 for name in ("collector.py", "evidence.py", "contract.py")},
            "operator_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "users_helper_sha256": hashlib.sha256((operator_dir / "stage_native_client_console.py").read_bytes()).hexdigest(),
            "native_client_source_sha256": installed_actor["source_sha256"],
            "fixed_actions": ["inventory", "remote_inventory", "read_fixture"],
            "capture_seconds": CAPTURE_SECONDS, "clock_budget_s": RTT_BUDGET_S,
            "native_events_from_controller": False}
    write_json(control_root / "frozen-plan.json", plan)
    report["frozen_plan_sha256"] = hashlib.sha256((control_root / "frozen-plan.json").read_bytes()).hexdigest()
    key = paramiko.Ed25519Key.from_private_key_file(str(KEY))
    soc = pinned_client(); guests = {}; clock_channels = {}; capture_streams = {}; samples = {name: [] for name in TARGETS}
    captures_finished = False
    def persist_clocks():
        path = control_root / "clock-queries.json"
        path.write_text(json.dumps(samples, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        bad = {asset: [row for row in rows if not row.get("accepted")] for asset, rows in samples.items()}
        (control_root / "clock-rejected-queries.json").write_text(json.dumps(bad, sort_keys=True, indent=2) + "\n")
    def collect_finished():
        nonlocal captures_finished
        outcomes = {}
        for asset, (stdout, stderr, remote_root) in capture_streams.items():
            tail = stdout.read(65536); error = stderr.read(16384); code = stdout.channel.recv_exit_status()
            outcome = {"returncode": code, "stderr_present": bool(error), "remote_root": remote_root,
                       "collector_stdout_tail": tail.decode("utf-8", errors="replace")}
            outcomes[asset] = outcome
            report["targets"][asset]["capture_completed"] = code == 0 and not error
        captures_finished = True
        write_json(control_root / "collector-outcomes.json", outcomes)
        public()
        return outcomes
    try:
        report["phase"] = "connect_and_verify_frozen_producers"; public()
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False, timeout=10)
        for asset, ip in TARGETS.items():
            channel = soc.get_transport().open_channel("direct-tcpip", (ip, 22), ("192.168.125.1", 0), timeout=10)
            guest = pinned_client(); guest.connect(ip, username="lab02", pkey=key, sock=channel,
                                                   look_for_keys=False, allow_agent=False, timeout=10)
            guests[asset] = guest
            verified = json.loads(root_command(guest, CHECK_SOURCE, {"asset": asset, "source_sha256": source_sha}))
            verify_live_source_result(asset, verified, source_sha)
            write_json(control_root / (asset.lower() + "-source-check.json"), verified)
            report["targets"][asset] = {"boot_id": verified["boot_id"], "source_sha256": verified["source_sha256"]}
            clock_channels[asset] = ClockChannel(guest, clocks.operator_wall_ns)
        report["phase"] = "prestarted_clock_before_capture"; public()
        for asset in TARGETS:
            for _ in range(6):
                row = clock_channels[asset].sample("before")
                samples[asset].append(row); persist_clocks()
            accepted = [row for row in samples[asset] if row["accepted"]]
            if not accepted or any(row["native"]["boot_id"] != report["targets"][asset]["boot_id"] for row in accepted):
                raise ValueError("before_clock_budget_or_boot_failed")
        report["phase"] = "start_both_native_captures"; public()
        report["run_start_reference_epoch"] = clocks.operator_wall_ns() / 1e9
        for asset, guest in guests.items():
            remote_root = "/root/lab02-native-capture-" + timestamp + "-" + asset.lower()
            command = shlex.join(["sudo", "-n", "/usr/bin/python3", "-B", "-u", "/opt/lab02/native-state-sensor/collector.py",
                                  "capture", "--output", remote_root, "--seconds", str(CAPTURE_SECONDS)])
            stdin, stdout, stderr = guest.exec_command(command, timeout=30); stdin.close()
            stdout.channel.settimeout(25)
            capture_streams[asset] = (stdout, stderr, remote_root)
            ready = json.loads(stdout.readline(16384))
            if ready.get("status") != "capture_ready" or ready.get("asset_id") != asset or ready.get("boot_id") != report["targets"][asset]["boot_id"]:
                raise ValueError("native_collector_not_ready")
            report["targets"][asset]["capture_ready"] = True
            write_json(control_root / (asset.lower() + "-collector-ready.json"), ready)
        report["phase"] = "run_fixed_users_actions_once"; report["stimulus_attempted"] = True; public()
        action_error = None
        action_started = clocks.operator_wall_ns() / 1e9
        try:
            args = SimpleNamespace(node=6, host="192.168.125.10", known_hosts=str(EVE_PINS), ssh_key=None, password_env=password_env)
            response = helper.run_native_actions(args, ["inventory", "remote_inventory", "read_fixture"])
            write_json(control_root / "controller-response-not-native-evidence.json", response)
            report["controller_helper_completed"] = True
        except Exception as error:
            action_error = type(error).__name__
            report["controller_helper_completed"] = False
            report["controller_error_class"] = action_error
        write_json(control_root / "operator-action-journal.json", {"native_evidence": False,
                   "requested_operations": plan["fixed_actions"], "reference_started_epoch": action_started,
                   "reference_finished_epoch": clocks.operator_wall_ns() / 1e9,
                   "controller_error_class": action_error})
        report["phase"] = "wait_for_actual_native_capture_completion"; public()
        outcomes = collect_finished()
        report["phase"] = "prestarted_clock_after_capture"; public()
        for asset in TARGETS:
            for _ in range(6):
                samples[asset].append(clock_channels[asset].sample("after")); persist_clocks()
        report["phase"] = "retrieve_independent_root_captures"; public()
        for asset, guest in guests.items():
            if not report["targets"][asset].get("capture_completed"):
                continue
            root = outcomes[asset]["remote_root"]
            acquisition_before = clocks.operator_wall_ns() / 1e9
            acquisition_qpc_before = time.perf_counter_ns()
            metadata = json.loads(root_command(guest, CAPTURE_METADATA,
                                  {"asset": asset, "root": root, "boot_id": report["targets"][asset]["boot_id"]}))
            metadata_received = clocks.operator_wall_ns() / 1e9
            metadata["reference_before_epoch"] = acquisition_before
            metadata["reference_received_epoch"] = metadata_received
            metadata["metadata_qpc_duration_ns"] = time.perf_counter_ns() - acquisition_qpc_before
            destination = raw_root / asset.lower(); destination.mkdir()
            file_receipts = {}
            for name in sorted(CAPTURE_NAMES):
                details = metadata["files"][name]
                file_before = clocks.operator_wall_ns() / 1e9
                file_qpc_before = time.perf_counter_ns()
                encoded = root_command(guest, FETCH_ONE, {"root": root, "name": name, **details}, maximum=(MAX_FILE + 2) // 3 * 4 + 16)
                file_received = clocks.operator_wall_ns() / 1e9
                file_receipts[name] = {"reference_before_epoch": file_before, "reference_received_epoch": file_received,
                                       "qpc_duration_ns": time.perf_counter_ns() - file_qpc_before,
                                       "sha256": details["sha256"], "bytes": details["bytes"]}
                content = base64.b64decode(encoded, validate=True)
                if len(content) != details["bytes"] or hashlib.sha256(content).hexdigest() != details["sha256"]:
                    raise ValueError("native_retrieval_hash_failed")
                with (destination / name).open("xb") as stream:
                    stream.write(content)
            acquisition_received = clocks.operator_wall_ns() / 1e9
            receipt = {"schema_version": 1, "asset_id": asset,
                       "raw_manifest_sha256": metadata["files"]["raw-capture.json"]["sha256"],
                       "reference_before_epoch": acquisition_before,
                       "reference_received_epoch": acquisition_received,
                       "metadata_reference_received_epoch": metadata_received,
                       "qpc_duration_ns": time.perf_counter_ns() - acquisition_qpc_before,
                       "receipt_kind": "first_complete_operator_raw_acquisition", "files": file_receipts,
                       "not_controller_response_or_capture_end": True}
            write_json(destination / "operator-receipt.json", receipt)
            write_json(control_root / (asset.lower() + "-operator-receipt.json"), receipt)
            metadata["first_complete_raw_reference_received_epoch"] = acquisition_received
            write_json(control_root / (asset.lower() + "-source-acquisition.json"), metadata)
            manifest = metadata["manifest"]
            accepted = [row for row in samples[asset] if row.get("accepted")]
            calibration = {"schema_version": 1, "asset_id": asset, "boot_id": manifest["boot_id"],
                           "method": "reference-bracketed-native-clock",
                           "samples": [{"reference_before_epoch": row["reference_before_epoch"],
                                        "native_epoch": row["native"]["native_epoch"],
                                        "reference_after_epoch": row["reference_after_epoch"]} for row in accepted],
                           "valid_raw_start_epoch": manifest["native_start_epoch"],
                           "valid_raw_end_epoch": manifest["native_end_epoch"]}
            write_json(destination / "clock-calibration.json", calibration)
            report["targets"][asset].update({"raw_files_acquired": 4,
                 "raw_manifest_sha256": metadata["files"]["raw-capture.json"]["sha256"],
                 "native_journal_bytes": metadata["files"]["journal.jsonl"]["bytes"],
                 "native_audit_bytes": metadata["files"]["audit.log"]["bytes"],
                 "clock_accepted_samples": len(accepted), "clock_rejected_samples": len(samples[asset]) - len(accepted),
                 "clock_calibration_sha256": hashlib.sha256((destination / "clock-calibration.json").read_bytes()).hexdigest()})
            try:
                if not any(row["phase"] == "before" for row in accepted) or not any(row["phase"] == "after" for row in accepted) or any(row["native"]["boot_id"] != manifest["boot_id"] for row in accepted):
                    raise ValueError("clock_capture_bracket_or_boot_failed")
                clock = evidence.clock_calibration(calibration, asset, manifest["boot_id"])
                report["targets"][asset].update(clock_valid=True, clock_offset_s=clock["offset_s"],
                                                clock_uncertainty_s=clock["uncertainty_s"])
            except Exception as error:
                report["targets"][asset].update(clock_valid=False, clock_error_class=type(error).__name__)
            public()
        if any(not report["targets"][asset].get("capture_completed") or report["targets"][asset].get("raw_files_acquired") != 4 for asset in TARGETS):
            raise ValueError("native_capture_incomplete")
        if any(not report["targets"][asset].get("clock_valid") for asset in TARGETS):
            raise ValueError("clock_calibration_refused_raw_captures_preserved")
        report.update(phase="raw_capture_and_clock_acquisition_complete",
                      status="actual_raw_capture_with_controller_response" if action_error is None else "actual_raw_capture_controller_refused")
    except Exception as error:
        report.update(status="failed_preserved", failed_phase=report["phase"], error_class=type(error).__name__)
        if capture_streams and not captures_finished:
            try:
                collect_finished()
            except Exception as secondary:
                report["capture_completion_error_class"] = type(secondary).__name__
    finally:
        persist_clocks()
        for channel in clock_channels.values():
            channel.close()
        for guest in guests.values():
            guest.close()
        soc.close()
        public()
    return receipt_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-env", choices=("LAB02_EVE_OPERATOR_PASSWORD",), default="LAB02_EVE_OPERATOR_PASSWORD")
    args = parser.parse_args()
    path = run(args.password_env)
    report = json.loads(path.read_text())
    print(json.dumps({"sanitized_receipt": str(path), "status": report["status"],
                      "stimulus_attempted": report["stimulus_attempted"], "metrics_claimed": False}))


if __name__ == "__main__":
    main()
