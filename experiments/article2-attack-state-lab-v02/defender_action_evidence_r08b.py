"""Typed, causally available defender context; never an attack-state oracle.

The source is an independently pinned root operator/controller record acquired
over pinned SSH. This assumes that operator/source root is trusted. It does not
prove a change against a compromised controller or supply native attack proof.
No ledger means unavailable features, rather than 'no protective change'.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import inspect
import json
import math
from pathlib import Path
import re

from enterprise_inputs_r08 import AdmittedEnterpriseBatch

PROTOCOL_SHA256 = "b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
NAMES = ("time_since_known_change", "old_binding_attempts", "repeat_name_resolution",
         "new_target_discovery", "operation_changes_after_known_change")
_TOKEN = object()
_HEX = re.compile(r"[a-f0-9]{64}")


def _sha(raw): return hashlib.sha256(raw).hexdigest()


def _json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out: raise ValueError("duplicate defender source field")
            out[key] = value
        return out
    def invalid(_): raise ValueError("nonfinite defender source value")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("finite original defender reference time required")
    return float(value)


def _pin(value):
    if not isinstance(value, str) or not _HEX.fullmatch(value): raise ValueError("independent SHA256 pin required")
    return value


def _read_operator_ledger():
    """Closed read-only program, executed only by a separate SSH collector."""
    import base64, hashlib, json, os, stat, time
    from pathlib import Path
    if os.geteuid() != 0: raise ValueError("trusted controller operator root required")
    path = Path('/root/lab02-defender-actions-r08b/actions.jsonl')
    for parent in path.parents:
        info = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("protected operator ledger parent required")
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8 * 1024 * 1024):
        raise ValueError("protected bounded operator ledger required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd); begin = time.time_ns()
        if (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino): raise ValueError("ledger inode changed")
        raw = os.read(fd, before.st_size)
        end = time.time_ns(); after = os.fstat(fd)
        if len(raw) != before.st_size or raw and not raw.endswith(b'\n') or after.st_size < before.st_size:
            raise ValueError("complete acquired ledger prefix required")
        if (after.st_dev, after.st_ino, after.st_uid, stat.S_IMODE(after.st_mode)) != (before.st_dev, before.st_ino, 0, 0o600):
            raise ValueError("ledger custody changed")
        # Recheck exactly the acquired prefix, without giving appended facts
        # an earlier receipt. Changes invalidate the complete acquisition.
        if os.pread(fd, len(raw), 0) != raw: raise ValueError("ledger prefix changed during acquisition")
        return {'schema_version': 1, 'kind': 'root_operator_defender_ledger_prefix_r08b',
            'source_path': str(path), 'source_uid': 0, 'source_mode': 384,
            'source_device': before.st_dev, 'source_inode': before.st_ino,
            'source_read_before_epoch_ns': begin, 'source_read_after_epoch_ns': end,
            'source_prefix_sha256': hashlib.sha256(raw).hexdigest(),
            'raw_ledger_base64': base64.b64encode(raw).decode('ascii')}
    finally: os.close(fd)


def reader_source():
    return (inspect.getsource(_read_operator_ledger) + "\nimport json\nprint(json.dumps(_read_operator_ledger(),sort_keys=True,separators=(',',':')))\n").encode()


def _file(root, descriptor, expected=None):
    if not isinstance(descriptor, dict) or set(descriptor) != {"path", "sha256"}: raise ValueError("closed defender file descriptor required")
    name = descriptor["path"]
    if not isinstance(name, str) or not name or Path(name).name != name: raise ValueError("local basename required")
    path = root / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 12 * 1024 * 1024: raise ValueError("bounded regular defender file required")
    raw = path.read_bytes()
    if _sha(raw) != _pin(descriptor["sha256"]) or expected is not None and descriptor["sha256"] != _pin(expected):
        raise ValueError("defender acquisition differs from independent pin")
    return raw


class AdmittedDefenderActions:
    __slots__ = ("_data",)

    def __init__(self, value, *, _token=None):
        if _token is not _TOKEN: raise ValueError("use independently pinned defender ledger loader")
        object.__setattr__(self, "_data", json.dumps(value, sort_keys=True, allow_nan=False).encode())

    def __setattr__(self, name, value): raise AttributeError("immutable defender admission")

    @property
    def manifest_sha256(self): return _json(self._data)["manifest_sha256"]

    @property
    def source_provenance(self): return copy.deepcopy(_json(self._data)["source_provenance"])

    def features_for(self, batch, rows):
        if not isinstance(batch, AdmittedEnterpriseBatch): raise ValueError("protected observable source required")
        from enterprise_features_r08b import prepare_entity_windows
        expected = prepare_entity_windows(batch, window_seconds=rows[0]["window_seconds"] if rows else 2.0)
        if len(rows) != len(expected) or any(any(row.get(k) != value for k, value in original.items()) for row, original in zip(rows, expected)):
            raise ValueError("defender context requires the exact protected entity projection")
        value = _json(self._data); output = []
        # Current HTTP/native schemas do not attest DNS resolution or the
        # pre/post mutation address semantics of their generic target field.
        # Consequently those reaction features remain missing, not false zero.
        for row in rows:
            if row["reference_clock_id"] != value["reference_clock_id"]:
                raise ValueError("defender and observation reference clocks differ")
            asof = _time(row["run_start_epoch"]) + _time(row["model_asof_s"])
            known = value["first_received_epoch"] <= asof
            candidates = [a for a in value["actions"] if known and a["status"] == "applied"
                and a["target_scope_id"] == row["target_scope_id"] and a["effective_interval_epoch"][1] <= asof
                and asof - a["effective_interval_epoch"][1] <= 30]
            features = dict.fromkeys(NAMES)
            if candidates:
                latest = max(candidates, key=lambda a: a["effective_interval_epoch"][1])
                features["time_since_known_change"] = asof - latest["effective_interval_epoch"][1]
            output.append({"features": features, "diagnostics": {
                "ledger_available": known, "known_action_count": len(value["actions"]) if known else 0,
                "applicable_action_count": len(candidates), "scope_clock_supported": True,
                "outcome_assurance": "trusted_protected_operator_record_only",
                "reasons": (["defender_ledger_not_yet_acquired"] if not known else []) +
                    ["address_dns_and_reaction_source_capabilities_unavailable"],
                "native_attack_evidence": False, "ground_truth_used": False}})
        return output


def load_defender_actions(root, manifest_sha256, *, enrollment_sha256, source_code_sha256):
    """Admit one actual acquisition; caller independently pins all trust roots.

    Original capture receipt is preserved on replay. The root operator's
    successful-change record is context, not independently measured attack GT.
    """
    root = Path(root)
    if root.is_symlink() or not root.is_dir(): raise ValueError("regular defender acquisition directory required")
    raw = _file(root, {"path": "manifest.json", "sha256": _pin(manifest_sha256)})
    manifest = _json(raw)
    if set(manifest) != {"schema_version", "kind", "protocol_sha256", "enrollment", "source_code", "capture", "receipt"}:
        raise ValueError("closed defender capture manifest required")
    if (manifest["schema_version"] != 1 or manifest["kind"] != "pinned_operator_defender_context_r08b"
            or manifest["protocol_sha256"] != PROTOCOL_SHA256): raise ValueError("matching defender protocol required")
    enrolled = _json(_file(root, manifest["enrollment"], enrollment_sha256))
    if (set(enrolled) != {"schema_version", "kind", "reference_clock_id", "transport", "trust_assumption"}
            or enrolled["schema_version"] != 1 or enrolled["kind"] != "root_ssh_operator_defender_context_r08b"
            or enrolled["trust_assumption"] != "operator_and_controller_root_trusted_no_remote_attestation"):
        raise ValueError("explicit independently enrolled source trust required")
    transport = enrolled["transport"]
    if (not isinstance(transport, dict) or set(transport) != {"route", "host_key_fingerprints", "agent_forwarding"}
            or transport["agent_forwarding"] is not False or not isinstance(transport["route"], list) or not transport["route"]
            or not isinstance(transport["host_key_fingerprints"], dict) or not transport["host_key_fingerprints"]):
        raise ValueError("actual pinned SSH custody enrollment required")
    source = _file(root, manifest["source_code"], source_code_sha256)
    if source != reader_source(): raise ValueError("reviewed fixed defender reader required")
    receipt = manifest["receipt"]
    if set(receipt) != {"reference_clock_id", "reference_before_epoch", "reference_received_epoch", "collector_before_monotonic_ns", "collector_received_monotonic_ns"}:
        raise ValueError("original actual defender acquisition bracket required")
    if receipt["reference_clock_id"] != enrolled["reference_clock_id"] or not isinstance(receipt["reference_clock_id"], str) or not receipt["reference_clock_id"]:
        raise ValueError("independent matching acquisition reference required")
    begin, received = _time(receipt["reference_before_epoch"]), _time(receipt["reference_received_epoch"])
    a, b = receipt["collector_before_monotonic_ns"], receipt["collector_received_monotonic_ns"]
    if (type(a) is not int or type(b) is not int or a < 0 or b < a or received < begin
            or abs((received-begin)-(b-a)/1e9) > .25): raise ValueError("invalid or discontinuous acquisition clock")
    capture = _json(_file(root, manifest["capture"]))
    expected = {"schema_version", "kind", "source_path", "source_uid", "source_mode", "source_device", "source_inode",
        "source_read_before_epoch_ns", "source_read_after_epoch_ns", "source_prefix_sha256", "raw_ledger_base64"}
    if (set(capture) != expected or capture["schema_version"] != 1 or capture["kind"] != "root_operator_defender_ledger_prefix_r08b"
            or capture["source_path"] != "/root/lab02-defender-actions-r08b/actions.jsonl" or capture["source_uid"] != 0
            or capture["source_mode"] != 384): raise ValueError("matching protected operator acquisition required")
    ledger = base64.b64decode(capture["raw_ledger_base64"], validate=True)
    if len(ledger) > 8*1024*1024 or ledger and not ledger.endswith(b"\n") or _sha(ledger) != _pin(capture["source_prefix_sha256"]):
        raise ValueError("exact complete defender source prefix required")
    actions, seen = [], set()
    fields = {"action_id", "target_scope_id", "reference_clock_id", "effective_interval_epoch", "status", "kind", "old_infrastructure_version", "new_infrastructure_version", "outcome_refs"}
    for raw_line in ledger.splitlines():
        if len(raw_line) > 32768: raise ValueError("defender record byte bound")
        action = _json(raw_line)
        if set(action) != fields or action["status"] not in ("applied", "not_applied", "unknown"):
            raise ValueError("closed action context, never labels, required")
        if action["reference_clock_id"] != receipt["reference_clock_id"]:
            raise ValueError("action outcome must use the independently enrolled reference clock")
        if action["kind"] not in ("address_change", "dns_change", "route_change", "service_rebind"):
            raise ValueError("known defender action kind required")
        for field in ("action_id", "target_scope_id", "old_infrastructure_version", "new_infrastructure_version"):
            if not isinstance(action[field], str) or not 0 < len(action[field]) <= 256: raise ValueError("bounded actual action identity required")
        if action["action_id"] in seen: raise ValueError("duplicate defender action")
        seen.add(action["action_id"])
        interval = action["effective_interval_epoch"]
        if not isinstance(interval, list) or len(interval) != 2 or _time(interval[1]) < _time(interval[0]): raise ValueError("actual action outcome bracket required")
        if action["status"] == "applied" and interval[1] > received:
            raise ValueError("future successful outcome cannot precede actual acquisition")
        refs = action["outcome_refs"]
        if not isinstance(refs, list) or len(refs) > 32 or action["status"] == "applied" and not refs:
            raise ValueError("successful operator record requires pinned outcome references")
        for ref in refs: _pin(ref)
        if action["status"] == "applied" and action["old_infrastructure_version"] == action["new_infrastructure_version"]:
            raise ValueError("successful mutation must change infrastructure version")
        actions.append(copy.deepcopy(action))
        if len(actions) > 10000: raise ValueError("defender action capacity exceeded")
    return AdmittedDefenderActions({"reference_clock_id": receipt["reference_clock_id"],
        "first_received_epoch": received, "actions": actions, "manifest_sha256": manifest_sha256,
        "source_provenance": {"root": str(root.resolve(strict=True)), "manifest_sha256": manifest_sha256, "enrollment_sha256": enrollment_sha256,
            "source_code_sha256": source_code_sha256, "capture_sha256": manifest["capture"]["sha256"],
            "reference_clock_id": receipt["reference_clock_id"], "first_received_epoch": received,
            "trust_assumption": enrolled["trust_assumption"]}}, _token=_TOKEN)
