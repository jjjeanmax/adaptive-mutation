"""Bounded, authority-free audit-tail index for a prospective NEW provider.

This is parsed data only: no protected batch/event type, source-custody check,
ticket assessment, proof admission, phase, clock correction or live activation.
The future provider must FIRST verify each original capture/receipt and source
custody, THEN append its cumulative audit bytes here. Replaying old capture
entries is handled by that provider's durable stream/checkpoint, not this index.

Integration hook: replace the future _snapshot's two lexical scans with
index.records()/index.groups(), after its audit inode/offset, immutable source
custody and listener checks. Feed observations() into first_audit_records; do
not replace their first receipts with a later group/poll/verification time.
Required-positive subset selection remains the provider's responsibility. Late
optional records may extend a parsed group but do not retime an earlier line.

Every new cumulative input must preserve the previous byte prefix. Rotation,
truncation, source/custody mismatch, conflict or capacity exhaustion halts this
index. There is no eviction, automatic epoch reset or inferred healthy idle.
An independently activated new profile/checkpoint is needed to start anew.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import math
from pathlib import Path
import re
import uuid

import evidence_v3 as frozen

FROZEN_PARSER_SOURCE_SHA256 = "68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286"
INDEX_KIND = "authority_free_native_audit_tail_index_v3b"
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_KEY_FIELDS = {"profile_canonical_sha256", "provider_module_sha256", "source_epoch",
               "audit_device", "audit_inode", "audit_start_offset"}


class AuditIndexRefusal(ValueError):
    pass


def _need(value, reason):
    if not value:
        raise AuditIndexRefusal(reason)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _digest(value):
    _need(isinstance(value, str) and _HEX.fullmatch(value), "closed_digest_required")
    return value


def _integer(value, minimum=0):
    _need(type(value) is int and value >= minimum, "exact_nonnegative_integer_required")
    return value


def _epoch(value):
    _need(type(value) in (int, float) and math.isfinite(value) and value > 0,
          "finite_positive_receipt_epoch_required")
    return value


def _key(value):
    _need(type(value) is dict and set(value) == _KEY_FIELDS, "closed_audit_index_key_required")
    for field in ("profile_canonical_sha256", "provider_module_sha256"):
        _digest(value[field])
    epoch = value["source_epoch"]
    _need(type(epoch) is dict and set(epoch) == {"asset_id", "boot_id", "producer_id"}
          and epoch["asset_id"] in {"DMZ", "INTERNAL"}, "closed_actual_source_epoch_required")
    for field in ("boot_id", "producer_id"):
        try:
            identity = uuid.UUID(epoch[field])
            valid = type(epoch[field]) is str and str(identity) == epoch[field] and identity.int > 0
        except (ValueError, TypeError, AttributeError):
            valid = False
        _need(valid, "canonical_nonzero_source_epoch_UUID_required")
    _integer(value["audit_device"])
    _integer(value["audit_inode"], 1)
    _integer(value["audit_start_offset"])
    return _canonical(value)


def custody_digest(snapshot):
    """Normalize an ALREADY VERIFIED snapshot; this function attests nothing.

    Growing audit file size is excluded. Actual source-file custody, listener
    epoch and every other audit-file identity/mode field remain in the digest.
    The future provider must validate before/after audit custody separately.
    """
    audit = dict(snapshot["audit_file_custody_before"])
    audit.pop("size")
    return _sha(_canonical({"audit_file": audit, "source_files": snapshot["custody"],
                            "listener_binding": snapshot["listener_binding"]}))


def _group_candidate(records):
    """Same grouping/validation as frozen.parse_audit, without lexical replay."""
    calls = [record["fields"] for record in records if record["type"] == "SYSCALL"]
    if not any(call.get("key") == frozen.capture.AUDIT_KEY for call in calls):
        return None
    _need(len(calls) == 1, "conflicting_or_duplicate_native_v3a_SYSCALL")
    call = calls[0]
    if call.get("arch") != "c000003e" or call.get("key") != frozen.capture.AUDIT_KEY:
        return None
    for kind in ("EXECVE", "SOCKADDR"):
        _need(sum(record["type"] == kind for record in records) <= 1,
              "conflicting_or_duplicate_native_v3a_" + kind)
    paths = [record["fields"] for record in records if record["type"] == "PATH"]
    items = [path["item"] for path in paths if "item" in path]
    _need(len(items) == len(set(items)) and len({_canonical(path) for path in paths}) == len(paths),
          "conflicting_or_duplicate_native_v3a_PATH")
    _need(sum(path.get("name") == str(frozen.c.FIXTURE) for path in paths) <= 1,
          "conflicting_native_v3a_fixed_PATH")
    when, serial = records[0]["audit_epoch_text"], records[0]["audit_serial"]
    try:
        return {"id": f"audit-v3a:{when}:{serial}", "epoch": frozen.epoch(float(when)),
                "serial": int(serial), "syscall": frozen.SYSCALLS[int(call["syscall"])],
                "pid": int(call["pid"]), "uid": int(call["uid"]),
                "success": call.get("success") == "yes", "exit": int(call["exit"]),
                "call": call, "records": records, "start": min(r["start"] for r in records),
                "end": max(r["end"] for r in records)}
    except KeyError:
        return None


class NativeAuditTailIndexV3b:
    """One source/profile/inode/offset epoch; caller metadata has no authority.

    `custody_sha256` must be computed by the future provider from its verified
    snapshot using custody_digest(). It is neither a role nor a model feature.
    Receipt/capture hashes identify the original protected acquisition artifacts;
    they are not the SHA of audit_raw alone. The index cannot authenticate them.
    max_line_bytes counts each LF-delimited span including its terminating LF,
    or the entire pending fragment; embedded CR does not reset this bound.
    """
    def __init__(self, key, *, custody_sha256, max_source_bytes=8 * 1024 * 1024,
                 max_retained_bytes=32 * 1024 * 1024, max_records=100000,
                 max_ingests=64, max_line_bytes=262144, max_retention_s=120.0):
        parser_path = Path(__file__).resolve().with_name("evidence_v3.py")
        _need(Path(frozen.__file__).resolve() == parser_path
              and _sha(parser_path.read_bytes()) == FROZEN_PARSER_SOURCE_SHA256,
              "frozen_parser_source_shadowed_or_changed")
        self._key_raw = _key(key)
        self._custody = _digest(custody_sha256)
        for number in (max_source_bytes, max_retained_bytes, max_records, max_ingests, max_line_bytes):
            _integer(number, 1)
        _need(max_source_bytes <= 8 * 1024 * 1024 and max_retained_bytes <= 128 * 1024 * 1024
              and max_records <= 100000 and max_ingests <= 4096 and max_line_bytes <= max_source_bytes,
              "bounded_audit_index_configuration_required")
        _epoch(max_retention_s)
        _need(max_retention_s <= 300, "bounded_audit_index_retention_span_required")
        self._limits = (max_source_bytes, max_retained_bytes, max_records, max_ingests,
                        max_line_bytes, max_retention_s)
        self._raw = b""
        self._consumed = 0
        self._records = []
        self._observations = []
        self._groups = OrderedDict()
        self._candidates = OrderedDict()
        self._receipts = {}
        self._record_bytes = self._candidate_bytes = self._observation_bytes = 0
        self._first_receipt = self._last_receipt = None
        self._halted = False
        self._refusal = None
        self._parse_calls = self._parsed_bytes = 0

    def _active(self):
        _need(not self._halted, "audit_index_halted")

    def append_cumulative(self, audit_raw, *, key, custody_sha256, raw_receipt_epoch,
                          capture_sha256, receipt_sha256):
        self._active()
        try:
            return self._append(audit_raw, key=key, custody_sha256=custody_sha256,
                                raw_receipt_epoch=raw_receipt_epoch,
                                capture_sha256=capture_sha256, receipt_sha256=receipt_sha256)
        except Exception as error:
            self._halted = True
            self._refusal = {"reason": str(error) if isinstance(error, AuditIndexRefusal)
                             else "malformed_new_audit_records", "error_type": type(error).__name__,
                             "candidate_bytes": len(audit_raw) if isinstance(audit_raw, bytes) else None,
                             "candidate_audit_sha256": _sha(audit_raw) if isinstance(audit_raw, bytes) else None,
                             "external_original_capture_retention_required": True}
            if isinstance(error, AuditIndexRefusal):
                raise
            raise AuditIndexRefusal("malformed_new_audit_records") from error

    def _append(self, audit_raw, *, key, custody_sha256, raw_receipt_epoch,
                capture_sha256, receipt_sha256):
        _need(_key(key) == self._key_raw, "audit_index_source_profile_or_inode_epoch_changed")
        _need(_digest(custody_sha256) == self._custody, "audit_index_custody_changed")
        _epoch(raw_receipt_epoch)
        _digest(capture_sha256)
        _digest(receipt_sha256)
        source_limit, retained_limit, record_limit, ingest_limit, line_limit, span = self._limits
        _need(type(audit_raw) is bytes and len(audit_raw) <= source_limit, "audit_source_byte_capacity")
        _need(len(audit_raw) >= len(self._raw), "audit_source_truncated")
        _need(audit_raw.startswith(self._raw), "audit_source_prior_byte_prefix_changed")
        _need(self._last_receipt is None or raw_receipt_epoch >= self._last_receipt,
              "audit_first_receipt_clock_regression")
        _need(self._first_receipt is None or raw_receipt_epoch - self._first_receipt <= span,
              "audit_index_retention_span_exceeded")
        identity = (capture_sha256, raw_receipt_epoch, len(audit_raw), _sha(audit_raw))
        if receipt_sha256 in self._receipts:
            _need(self._receipts[receipt_sha256] == identity, "audit_acquisition_receipt_conflict")
            return ()
        _need(len(self._receipts) < ingest_limit, "audit_acquisition_inventory_capacity")
        # Only LF-complete input is lexed. A trailing CR/UTF-8 fragment remains
        # opaque until the LF arrives, matching the frozen whole-prefix parser.
        completed = audit_raw.rfind(b"\n", self._consumed) + 1
        completed = max(completed, self._consumed)
        delta = audit_raw[self._consumed:completed]
        _need(all(len(span) + 1 <= line_limit for span in delta.split(b"\n")[:-1])
              and len(audit_raw) - completed <= line_limit, "audit_line_byte_capacity")
        parsed = frozen.parse_audit_records(delta, json.loads(self._key_raw)["audit_start_offset"] + self._consumed) if delta else []
        for record in parsed:
            record["start"] += self._consumed
            record["end"] += self._consumed
        _need(len(self._records) + len(parsed) <= record_limit, "audit_record_inventory_capacity")
        additions = []
        observations = []
        updates = OrderedDict()
        for record in parsed:
            encoded = _canonical(record)
            group_key = (record["audit_epoch_text"], record["audit_serial"])
            if group_key not in updates:
                updates[group_key] = list(self._groups.get(group_key, ()))
            updates[group_key].append(encoded)
            additions.append(encoded)
            observations.append(_canonical({"record": record, "first_raw_receipt_epoch": raw_receipt_epoch,
                                             "first_capture_sha256": capture_sha256,
                                             "first_receipt_sha256": receipt_sha256}))
        candidates = {}
        for group_key, records in updates.items():
            candidate = _group_candidate([json.loads(raw) for raw in records])
            candidates[group_key] = None if candidate is None else _canonical(candidate)
        next_record_bytes = self._record_bytes + sum(map(len, additions))
        next_observation_bytes = self._observation_bytes + sum(map(len, observations))
        next_candidate_bytes = self._candidate_bytes + sum(len(value) if value is not None else 0 for value in candidates.values())
        next_candidate_bytes -= sum(len(self._candidates[key]) if self._candidates.get(key) is not None else 0 for key in candidates)
        _need(len(audit_raw) + next_record_bytes + next_observation_bytes + next_candidate_bytes <= retained_limit,
              "audit_retained_inventory_byte_capacity")
        # Commit only after parsing, conflict checks and all capacity checks.
        self._raw, self._consumed = audit_raw, completed
        self._records.extend(additions)
        self._observations.extend(observations)
        for group_key, records in updates.items():
            self._groups[group_key] = tuple(records)
            self._candidates[group_key] = candidates[group_key]
        self._record_bytes, self._observation_bytes, self._candidate_bytes = next_record_bytes, next_observation_bytes, next_candidate_bytes
        self._receipts[receipt_sha256] = identity
        if self._first_receipt is None:
            self._first_receipt = raw_receipt_epoch
        self._last_receipt = raw_receipt_epoch
        self._parse_calls += bool(delta)
        self._parsed_bytes += len(delta)
        return tuple(json.loads(raw) for raw in observations)

    def records(self):
        self._active()
        return [json.loads(raw) for raw in self._records]

    def groups(self):
        self._active()
        return [json.loads(raw) for raw in self._candidates.values() if raw is not None]

    def observations(self):
        self._active()
        return [json.loads(raw) for raw in self._observations]

    def diagnostics(self):
        return {"kind": INDEX_KIND, "authority": "none", "halted": self._halted,
                "refusal": None if self._refusal is None else json.loads(_canonical(self._refusal)),
                "source_bytes": len(self._raw), "complete_bytes": self._consumed,
                "pending_partial_line_bytes": len(self._raw) - self._consumed,
                "record_count": len(self._records), "group_count": len(self._groups),
                "ingest_count": len(self._receipts), "lexical_parse_calls": self._parse_calls,
                "lexically_parsed_bytes": self._parsed_bytes,
                "retained_payload_bytes": len(self._raw) + self._record_bytes + self._observation_bytes + self._candidate_bytes,
                "empty_input_establishes_no_q0_or_healthy_idle": True,
                "does_not_authenticate_source_or_receipt_claims": True}
