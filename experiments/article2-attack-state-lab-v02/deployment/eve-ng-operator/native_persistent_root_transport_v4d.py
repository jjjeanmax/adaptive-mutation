"""Additive diagnostic acquisition TCB; frozen reader and positive wire intact.

This is a new worker/class/profile, never a v4c worker-hash alias. Only failed
control frames add an AST-whitelisted ValueError constant. Failed close records
actual SSH exit and bounded byte counts before rejection; it cannot admit data.
Count-only retention applies to the new failed-query observation path. The
original normal-close path still retains its raw suffix/stderr artifacts; no
blanket confidentiality claim is made for all failure paths.
Importing this module starts no process, source, connection or snapshot.
"""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import time
import types

HERE = Path(__file__).resolve()
BASE = HERE.with_name("native_persistent_root_transport_v4c.py")
BASE_SHA = "9ccb3134419d283ca9912659ae690c4a7bac6bf6b5f056887c7c765e9912a385"
MODULE_SHA = hashlib.sha256(HERE.read_bytes()).hexdigest()
_source = BASE.read_bytes()
if hashlib.sha256(_source).hexdigest() != BASE_SHA:
    raise ValueError("unchanged_v4c_acquisition_TCB_required")


def _constants():
    """Only literal ValueError/need/require reasons in pinned frozen readers."""
    pins = {
        "capture_v3.py": "cb50871d867df26afe638bed5ab73c491d670ecedfddbe9cc76b02e0cdf1e06c",
        "contract_v3.py": "b7d6a0d11dafca33454d0fae85b56a0c288d4c7b64199bdbd8bdf2e82650194a",
        "producer_v3.py": "778d3bc5c22e27bde2f804ca34e7f5e17e76f8fe88bae8a0f9e4f0af939b2eb7",
    }
    values = set()
    for name, pin in pins.items():
        raw = (BASE.parent.parent / "native-state-sensor-v3" / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError("pinned_error_constant_sources_required")
        for node in ast.walk(ast.parse(raw)):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            index = 0 if node.func.id == "ValueError" else 1
            if node.func.id in ("ValueError", "need", "require") and len(node.args) > index:
                value = node.args[index]
                if isinstance(value, ast.Constant) and type(value.value) is str:
                    values.add(value.value)
    return tuple(sorted(values)), pins


VALUE_ERROR_CONSTANTS, ERROR_CONSTANT_SOURCE_PINS = _constants()


def _replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError("one_closed_diagnostic_TCB_delta_required")
    return source.replace(old, new)


def _observe_failed_actual_exit(worker):
    """Bounded drain to counts only. An exit code never becomes source success."""
    worker._exit_observation_attempted_v4d = True
    existing = worker.directory / "worker-exit.json"
    if existing.exists():
        # The original normal-close path persists status/counts before its
        # success predicate. Keep that receipt; never observe/drain it twice.
        known = json.loads(existing.read_bytes())
        if (known.get("kind") != "actual_persistent_root_SSH_worker_exit_v4c"
                or known.get("worker") != worker.worker
                or type(known.get("actual_SSH_exit_code")) is not int):
            raise ValueError("exact_original_close_receipt_required")
        code = known["actual_SSH_exit_code"]
        exited = code >= 0
        value = {**known, "kind": "actual_persistent_root_SSH_worker_exit_v4d",
            "observed_SSH_exit_status": code, "actual_SSH_exit_code": code if exited else None,
            "actual_SSH_exit_verified": exited,
            "state": "closed_unsuccessful" if exited else "ownership_unresolved",
            "source_success_or_admission": False, "failed_control_or_query": True,
            "original_normal_close_receipt_retained": True,
            "second_status_observation_performed": False}
        worker._save("worker-failed-exit-observation.json", value)
        return value
    channel = worker.channel
    suffix = len(worker.reader.buffer)
    worker.reader.buffer.clear()
    stderr = 0
    deadline = time.monotonic() + 5
    reason = None
    while True:
        if suffix > _module.MAX_REPLY + 3 * _module.MAX_FRAME or stderr > 65536:
            reason = "failed_exit_drain_byte_bound"
            break
        try:
            if channel.recv_ready():
                suffix += len(channel.recv(65536))
            if channel.recv_stderr_ready():
                stderr += len(channel.recv_stderr(4096))
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
        except BaseException:
            reason = "failed_exit_observation_transport_error"
            break
        if time.monotonic() >= deadline:
            reason = "failed_exit_observation5_exhausted"
            break
        time.sleep(.01)
    try:
        ready = channel.exit_status_ready()
        observed_status = channel.recv_exit_status() if ready else None
        # Paramiko can return -1 for closed EOF without a server exit status.
        # That is not an observed process exit and still needs postflight.
        exited = type(observed_status) is int and observed_status >= 0
        code = observed_status if exited else None
        if ready and not exited:
            reason = "SSH_exit_status_unavailable"
        drained = not channel.recv_ready() and not channel.recv_stderr_ready() and reason is None
    except BaseException:
        exited, code, drained = False, None, False
        observed_status = None
        reason = "failed_exit_observation_transport_error"
    value = {
        "kind": "actual_persistent_root_SSH_worker_exit_v4d",
        "worker": worker.worker, "queries": worker.sequence,
        "actual_SSH_exit_verified": bool(exited), "actual_SSH_exit_code": code,
        "observed_SSH_exit_status": observed_status,
        "stdout_suffix_bytes": suffix, "stderr_bytes": stderr,
        "bounded_drain_complete": drained, "observation_failure": reason,
        "state": "closed_unsuccessful" if exited else "ownership_unresolved",
        "source_success_or_admission": False, "failed_control_or_query": True,
        "raw_suffix_or_stderr_exported": False,
    }
    # This durable observation precedes every rejection, even SSH exit21.
    worker._save("worker-failed-exit-observation.json", value)
    if exited:
        worker._save("worker-exit.json", value)
    else:
        worker._save("worker-close-HOLD.json", value)
    return value


_text = _source.decode("utf-8")
_text = _replace(_text, "class PersistentNativeRootV4c:", "class PersistentNativeRootV4d:")
_text = _replace(_text, 'if header.get("kind") == "native_root_worker_failed_v4c":',
    'if header.get("kind") == "native_root_worker_failed_v4d":\n'
    '                require(set(header) == {"schema_version", "kind", "worker", "last_query_id", "error_type", "no_automatic_retry", "constant_error"}\n'
    '                    and header["constant_error"] in (*VALUE_ERROR_CONSTANTS, "not_whitelisted_detail_withheld"),\n'
    '                    "bounded_whitelisted_failed_control_required")\n'
    '                self._save("worker-failure-control.json", header)')
_old_close = '''                self.stdin.channel.shutdown_write()
                self._save("worker-close-HOLD.json", {"kind":"persistent_root_worker_exit_unresolved_v4c",
                    "worker":self.worker, "no_source_rotation_until_actual_exit_verified":True,
                    "external_timeout_seconds":WORKER_TIMEOUT_SECONDS})
                self.channel.close()
                raise ValueError("failed_worker_actual_exit_requires_separate_pinned_postflight")'''
_new_close = '''                self.stdin.channel.shutdown_write()
                observed = _observe_failed_actual_exit(self)
                if observed["actual_SSH_exit_verified"]:
                    raise ValueError("closed_unsuccessful_native_worker_NO_source_admission")
                raise ValueError("failed_worker_actual_exit_requires_separate_pinned_postflight")'''
_text = _replace(_text, _old_close, _new_close)
_text = _replace(_text, '''        except BaseException as error:
            self.failed = True
            self._save("worker-close-error.json",''', '''        except BaseException as error:
            self.failed = True
            if not getattr(self, "_exit_observation_attempted_v4d", False):
                _observe_failed_actual_exit(self)
            self._save("worker-close-error.json",''')
_module = types.ModuleType("isolated_pinned_native_persistent_root_diagnostic_v4d")
_module.__file__ = str(BASE)
_module.VALUE_ERROR_CONSTANTS = VALUE_ERROR_CONSTANTS
_module._observe_failed_actual_exit = _observe_failed_actual_exit
exec(compile(_text, "<pinned_v4c_plus_failure_diagnostics_and_failed_exit_observation>", "exec"), _module.__dict__)
_old_failure = ''' emit({'schema_version':4,'kind':'native_root_worker_failed_v4c','worker':worker,'last_query_id':previous,
  'error_type':type(error).__name__,'no_automatic_retry':True})'''
_new_failure = ''' constant = str(error) if isinstance(error,ValueError) and str(error) in FROZEN_VALUE_ERROR_CONSTANTS else 'not_whitelisted_detail_withheld'
 emit({'schema_version':4,'kind':'native_root_worker_failed_v4d','worker':worker,'last_query_id':previous,
  'error_type':type(error).__name__,'no_automatic_retry':True,'constant_error':constant})'''
_module._WORKER_BODY = _replace(_module._WORKER_BODY, _old_failure, _new_failure)
WORKER_SOURCE = "FROZEN_SOURCE_PINS=" + repr(_module.SOURCE_PINS) + "\nFROZEN_VALUE_ERROR_CONSTANTS=" + repr(VALUE_ERROR_CONSTANTS) + "\n" + _module._WORKER_BODY
WORKER_SHA256 = hashlib.sha256(WORKER_SOURCE.encode()).hexdigest()
_module.WORKER_SOURCE, _module.WORKER_SHA256 = WORKER_SOURCE, WORKER_SHA256
PersistentNativeRootV4d = _module.PersistentNativeRootV4d
SOURCE_PINS, WORKER_EXIT_PROBE = _module.SOURCE_PINS, _module.WORKER_EXIT_PROBE
canonical, sha, native_providers = _module.canonical, _module.sha, _module.native_providers
PartialFrameRead = _module.PartialFrameRead
PROVENANCE = {"kind": "prospective_native_persistent_root_diagnostics_v4d", "module_sha256_raw": MODULE_SHA,
    "parent_transport_sha256_raw": BASE_SHA, "worker_sha256": WORKER_SHA256,
    "error_constant_source_pins": ERROR_CONSTANT_SOURCE_PINS, "frozen_root_snapshot_modified": False,
    "positive_capture_wire_changed": False, "failed_control_frame_kind": "native_root_worker_failed_v4d",
    "nonzero_SSH_exit_admits_source": False, "new_explicit_TCB_profile_required": True,
    "new_failed_query_observation_exports_raw_suffix_or_stderr": False,
    "original_normal_close_raw_suffix_stderr_retention_unchanged": True,
    "blanket_all_failure_secrecy_claimed": False,
    "remote_or_formal_qualification_claimed": False}
