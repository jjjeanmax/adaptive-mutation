"""Closed USERS cohort console operations. Import never connects or runs traffic."""
from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import queue
import re
import secrets
import shlex
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
OPERATOR = HERE.parent / "eve-ng-operator"
sys.path.insert(0, str(OPERATOR))
try:
    from stage_native_client_console import NativeClientConsole
    from operator_console import IDENTITY_PROGRAM, connect, inventory
    from operator_contract import Refused, select_process, validate_guest_identity
finally:
    sys.path.remove(str(OPERATOR))

_spec = importlib.util.spec_from_file_location("reviewed_cohort_traffic_source", HERE / "traffic_client.py")
traffic = importlib.util.module_from_spec(_spec);_spec.loader.exec_module(traffic)
PUBLIC_PATH = "/home/lab02/.local/lib/lab02-corporate-cohort/traffic_client.py"
PRIVATE_PATH = "/home/lab02/.config/lab02-corporate-cohort/users.json"
CAPTURE_BUDGET_S = 16.0
FRAME_BUDGET_S = 55.0
MAX_PAYLOAD = 49152


def source_bytes():
    path = HERE / "traffic_client.py"
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise Refused("cohort_reviewed_source_required")
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if not 0 < len(raw) <= 24576:
        raise Refused("cohort_source_size")
    return raw


def source_sha256():
    return hashlib.sha256(source_bytes()).hexdigest()


def validate_users(users):
    if (not isinstance(users, dict) or set(users) != set(traffic.PRINCIPALS)
            or any(not isinstance(value, str) or not 1 <= len(value) <= 256
                   or any(ord(ch) < 32 or ord(ch) > 126 for ch in value) for value in users.values())):
        raise Refused("cohort_exact_six_private_passwords_required")
    raw = json.dumps(users, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > 8192:
        raise Refused("cohort_private_payload_size")
    return raw


INSTALL_PROGRAM = r'''import base64,hashlib,json,os,pathlib,pwd,stat
if os.geteuid()!=1000 or pwd.getpwuid(1000).pw_dir!='/home/lab02':raise SystemExit(1)
if set(payload)!={'traffic_client.py','users.json'}:raise SystemExit(2)
files={name:base64.b64decode(value,validate=True)for name,value in payload.items()}
if hashlib.sha256(files['traffic_client.py']).hexdigest()!=source_sha256:raise SystemExit(3)
users=json.loads(files['users.json']);principals={r+'_'+p for p in('tr','va','te')for r in('emp','qa')}
if set(users)!=principals or any(not isinstance(v,str)or not 1<=len(v)<=256 or any(ord(c)<32 or ord(c)>126 for c in v)for v in users.values())or len(files['users.json'])>8192:raise SystemExit(4)
home=pathlib.Path('/home/lab02');public=home/'.local/lib/lab02-corporate-cohort';private=home/'.config/lab02-corporate-cohort'
if public.exists()or public.is_symlink()or private.exists()or private.is_symlink():raise SystemExit(5)
targets={'traffic_client.py':public/'traffic_client.py','users.json':private/'users.json'}
for path in targets.values():
 for parent in path.parents:
  if parent.exists()or parent.is_symlink():
   st=parent.lstat()
   if parent.is_symlink()or not stat.S_ISDIR(st.st_mode)or st.st_uid not in{0,1000}or st.st_mode&0o022:raise SystemExit(6)
for path in(home/'.local',home/'.local/lib',public,home/'.config',private):
 if not path.exists():path.mkdir(mode=0o700)
 st=path.lstat()
 if path.is_symlink()or st.st_uid!=1000 or st.st_mode&0o022 or path in(public,private)and st.st_mode&0o077:raise SystemExit(7)
for name,path in targets.items():
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb')as stream:stream.write(files[name]);stream.flush();os.fsync(stream.fileno())
print(json.dumps({'status':'cohort_client_staged_not_executed','node':6,'uid':1000,'source_sha256':source_sha256,'credential_count':6,'private_payload_in_receipt':False}))
'''


def _operations(principal, action, *, warmup=False):
    first, second = traffic.plan(principal, action, "public-operation-validation-only")
    return [(method, route, status) for method, route, _, status in (first if warmup else first + second)]


def _observations(rows, expected):
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise Refused("cohort_unexpected_operation_count")
    clean = []
    for row, (method, route, status) in zip(rows, expected):
        if (not isinstance(row, dict) or set(row) != {"method", "route", "status", "elapsed_s"}
                or row["method"] != method or row["route"] != route or row["status"] != status or type(row["status"]) is not int
                or type(row["elapsed_s"]) not in (int, float) or not math.isfinite(row["elapsed_s"])
                or not 0 <= row["elapsed_s"] <= traffic.TOTAL_BUDGET_S):
            raise Refused("cohort_unexpected_operation_result")
        clean.append(dict(row))
    return clean


def _capture(callback, ready):
    """Bound a root-provided read-only acquisition callback; never log errors."""
    result = queue.Queue(maxsize=1)
    def invoke():
        try:result.put((True, callback(copy.deepcopy(ready))))
        except Exception:result.put((False, None))
    threading.Thread(target=invoke, daemon=True).start()
    try:ok, receipt = result.get(timeout=CAPTURE_BUDGET_S)
    except queue.Empty:raise Refused("cohort_capture_callback_deadline") from None
    if (not ok or not isinstance(receipt, dict) or not isinstance(receipt.get("manifest_sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", receipt["manifest_sha256"])
            or type(receipt.get("reference_received_epoch")) not in (int, float)
            or not math.isfinite(receipt["reference_received_epoch"]) or receipt["reference_received_epoch"] < 0):
        raise Refused("cohort_actual_capture_receipt_required")
    return {key: receipt[key] for key in ("manifest_sha256", "reference_received_epoch")}


def _json_line(raw):
    try:return json.loads(raw)
    except ValueError:raise Refused("cohort_invalid_control_frame") from None


class CohortConsole(NativeClientConsole):
    def _prepare_private_stdin(self):
        command = ("stty -echo; set +o history; unset HISTFILE; "
            "if [[ -o history || -v HISTFILE ]]; then false; else /usr/bin/python3 -c " + shlex.quote(
                "import json,termios;print(json.dumps({'terminal_echo':bool(termios.tcgetattr(0)[3]&termios.ECHO),'history_disabled':True}))") + "; fi")
        if self._fixed_frame(command) != {"terminal_echo": False, "history_disabled": True}:
            raise Refused("cohort_echo_and_history_must_be_disabled_before_payload")

    def stage(self, users):
        credentials = validate_users(users)
        raw = source_bytes();source_pin = hashlib.sha256(raw).hexdigest()
        payload = {"traffic_client.py": base64.b64encode(raw).decode(), "users.json": base64.b64encode(credentials).decode()}
        encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
        if len(encoded) > MAX_PAYLOAD:
            raise Refused("cohort_private_payload_size")
        self._prepare_private_stdin()
        chunks = "\n".join(repr(encoded[i:i+512]) for i in range(0, len(encoded), 512))
        program = "import base64,json\npayload=json.loads(base64.b64decode((\n" + chunks + "\n)))\nsource_sha256=" + repr(source_pin) + "\n" + INSTALL_PROGRAM
        delimiter = "LAB02_COHORT_PRIVATE_STDIN_" + secrets.token_hex(16)
        value = self._fixed_frame("/usr/bin/python3 - <<'" + delimiter + "'\n" + program + "\n" + delimiter, restore_echo=True)
        expected = {"status": "cohort_client_staged_not_executed", "node": 6, "uid": 1000, "source_sha256": source_pin,
                    "credential_count": 6, "private_payload_in_receipt": False}
        if value != expected:raise Refused("cohort_private_stage_receipt_invalid")
        return expected

    def run_sequence(self, principal, action, expected_source_sha256, *, on_ready=None):
        if principal not in traffic.PRINCIPALS or action not in traffic.ACTIONS or expected_source_sha256 != source_sha256():
            raise Refused("cohort_fixed_principal_action_source_required")
        probe = action in {"route_probe", "credential_probe"}
        if probe and not callable(on_ready):raise Refused("cohort_probe_requires_actual_capture_callback")
        self._prepare_private_stdin()
        # No password, credential JSON, key or callback content enters argv.
        program = ("import hashlib,os,pathlib,runpy,stat,sys; p=pathlib.Path(" + repr(PUBLIC_PATH) + "); "
            "st=p.lstat(); assert not p.is_symlink() and stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()==1000 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600; "
            "assert hashlib.sha256(p.read_bytes()).hexdigest()==" + repr(expected_source_sha256) + "; "
            "sys.argv=['traffic_client.py','--principal'," + repr(principal) + ",'--action'," + repr(action) + "]; runpy.run_path(str(p),run_name='__main__')")
        command = "/usr/bin/timeout --signal=TERM --kill-after=2 52s /usr/bin/python3 -B -c " + shlex.quote(program)
        nonce = secrets.token_hex(16)
        start, end = "__LAB02_COHORT_" + nonce + "_BEGIN__", "__LAB02_COHORT_" + nonce + "_END__"
        frame = "{ printf '\\n%s\\n' " + shlex.quote(start) + "; " + command + "; _lab02_rc=$?; stty echo; printf '\\n%s:%s\\n' " + shlex.quote(end) + " \"$_lab02_rc\"; }\n"
        if any(len(line.encode()) > 3500 for line in frame.splitlines()):raise Refused("cohort_public_command_tty_line_limit")
        begun = time.monotonic();self.channel.sendall(frame.encode("ascii"))
        ending = re.compile(r"(?:^|\n)" + re.escape(end) + r":([0-9]{1,3})(?:\n|$)")
        def final(text):
            match = ending.search(text)
            if match is None:return None
            prefix = text[:match.start()].strip()
            lines = [line for line in prefix.splitlines() if line.startswith("{")]
            if not lines:raise Refused("cohort_missing_final_control")
            return _json_line(lines[-1]), int(match[1])
        def phase(text):
            marker = "\n" + start + "\n"
            if marker not in "\n" + text:return None
            body = ("\n" + text).split(marker, 1)[1]
            completed = final(body)
            if completed is not None:return "final", completed
            # read_until receives arbitrary serial/TCP fragments. A JSON tail
            # without its newline is incomplete, not an invalid control frame.
            for line in body.split("\n")[:-1]:
                if line.startswith("{"):
                    value = _json_line(line)
                    if value.get("status") == "authenticated_phase_ready":return "ready", value
            return None
        kind, value = self.read_until(phase, FRAME_BUDGET_S)
        capture_receipt = None
        if kind == "ready":
            continuation = value.get("continuation") if isinstance(value, dict) else None
            valid_token = isinstance(continuation, str) and re.fullmatch(r"[a-f0-9]{32}", continuation)
            try:
                if (not probe or not isinstance(value, dict) or set(value) != {"kind", "status", "continuation", "observations"}
                        or value["kind"] != "operator_control_not_observation" or not valid_token):
                    raise Refused("cohort_unexpected_authentication_barrier")
                clean = _observations(value["observations"], _operations(principal, action, warmup=True))
                control = {"kind": "operator_control_not_observation", "status": "authenticated_phase_ready", "observations": clean}
                capture_receipt = _capture(on_ready, control)
            except Exception:
                self.channel.sendall(("ABORT " + (continuation if valid_token else "") + "\n").encode("ascii"))
                self.read_until(final, max(.1, FRAME_BUDGET_S - (time.monotonic() - begun)))
                raise Refused("cohort_capture_failed_aborted_and_drained") from None
            self.channel.sendall(("CONTINUE " + value["continuation"] + "\n").encode("ascii"))
            value = self.read_until(final, max(.1, FRAME_BUDGET_S - (time.monotonic() - begun)))
        result, code = value
        if (code or not isinstance(result, dict) or set(result) != {"kind", "status", "observations", "native_evidence"}
                or result["kind"] != "operator_control_not_observation" or result["status"] != "bounded_https_sequence_completed"
                or result["native_evidence"] is not False or probe and capture_receipt is None):
            raise Refused("cohort_bounded_sequence_not_completed")
        observations = _observations(result["observations"], _operations(principal, action))
        return {"kind": "operator_control_not_observation", "status": "cohort_sequence_completed", "principal": principal,
                "action": action, "source_sha256": expected_source_sha256, "observations": observations,
                "authentication_capture": capture_receipt, "native_evidence": False, "private_payload_in_receipt": False}


def _with_console(args, operation, *, expected_process=None):
    if args.node != 6:raise Refused("cohort_users_node_only")
    ssh = connect(args)
    try:
        selected = select_process(inventory(ssh), 6)
        if expected_process is not None and selected != expected_process:raise Refused("cohort_qemu_identity_changed")
        if select_process(inventory(ssh), 6) != selected:raise Refused("cohort_qemu_changed_before_console")
        channel = ssh.get_transport().open_channel("direct-tcpip", ("127.0.0.1", selected["serial"]["port"]), ("127.0.0.1", 0), timeout=10)
        try:
            console = CohortConsole(channel);console.idle_prompt("USERS-QA")
            identity = console._fixed_frame("/usr/bin/python3 -c " + shlex.quote(IDENTITY_PROGRAM))
            validate_guest_identity(identity, 6)
            result = operation(console)
            result["qemu_identity"] = {key: selected[key] for key in ("node", "pid", "start_ticks", "expected_mac", "serial")}
            return result
        finally:channel.close()
    finally:ssh.close()


def stage(args, users, *, expected_process=None):
    validate_users(users)
    return _with_console(args, lambda console: console.stage(users), expected_process=expected_process)


def run_case(args, principal, action, expected_source_sha256, *, on_ready=None, expected_process=None):
    if principal not in traffic.PRINCIPALS or action not in traffic.ACTIONS or expected_source_sha256 != source_sha256():
        raise Refused("cohort_fixed_principal_action_source_required")
    if action in {"route_probe", "credential_probe"} and not callable(on_ready):
        raise Refused("cohort_probe_requires_actual_capture_callback")
    return _with_console(args, lambda console: console.run_sequence(principal, action, expected_source_sha256, on_ready=on_ready),
                         expected_process=expected_process)
