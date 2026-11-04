"""Bind independently replayed authorization context to exact runtime inputs.

Only the versioned protected-source loaders call ``verified_context_admission``
after verifying registry custody, authentication and each event association.
This module binds that result; it does not replace those source checks or prove
benign intent. Serialized assessments and caller supplied trust flags cannot be
used as a runtime snapshot.
"""
from __future__ import annotations

import hashlib
import json
import math
from types import MappingProxyType

from authz_context import ContextAssessment, DUAL_USE_MODE

_TOKEN = object()


def _bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError):
        raise ValueError("authorization evidence must be finite canonical JSON") from None


def _digest(value):
    return hashlib.sha256(_bytes(value)).hexdigest()


def _assessment_digest(assessment):
    if not isinstance(assessment, ContextAssessment):
        raise ValueError("recomputed pinned authorization assessment required")
    export = assessment.to_dict()
    if (assessment.available != (export["status"] == "known")
            or assessment.issuer_id != export["issuer_id"]
            or assessment.public_key_sha256 != export["public_key_sha256"]
            or dict(assessment.observation) != export["observation"]
            or assessment.source_context != export["source_context"]):
        raise ValueError("verified authorization assessment was modified")
    return _digest(export)


def _contract(profile):
    policy = profile.get("native_authorization_contract") if isinstance(profile, dict) else None
    if (not isinstance(policy, dict) or set(policy) != {"schema_version", "mode", "issuer_id", "public_key_sha256"}
            or type(policy["schema_version"]) is not int or policy["schema_version"] != 1
            or policy["mode"] != DUAL_USE_MODE or not isinstance(policy["issuer_id"], str)
            or not policy["issuer_id"] or not isinstance(policy["public_key_sha256"], str)
            or len(policy["public_key_sha256"]) != 64
            or any(c not in "0123456789abcdef" for c in policy["public_key_sha256"])):
        raise ValueError("explicit pinned authorization evidence contract required")
    return policy


def _inventory(records):
    if not isinstance(records, list) or not records:
        raise ValueError("authorization admission requires observed windows")
    windows, event_ids = {}, set()
    for row in records:
        if not isinstance(row, dict) or not isinstance(row.get("family_id"), str) or not row["family_id"]:
            raise ValueError("authorization window identity required")
        index = row.get("window_index")
        if type(index) is not int or index < 0:
            raise ValueError("authorization window index required")
        key = (row["family_id"], index)
        if key in windows:
            raise ValueError("duplicate authorization window")
        if not isinstance(row.get("events"), list) or not row["events"]:
            raise ValueError("authorization admission requires actual events")
        for event in row["events"]:
            identifier = event.get("event_id") if isinstance(event, dict) else None
            if not isinstance(identifier, str) or not identifier or identifier in event_ids:
                raise ValueError("duplicate or missing authorization event identity")
            for field in ("occurred_s", "received_s"):
                value = event.get(field)
                if type(value) not in (int, float) or not math.isfinite(value):
                    raise ValueError("finite authorization event timestamps required")
            event_ids.add(identifier)
        windows[key] = _digest(row)
    return windows, event_ids


class ContextAdmission:
    """Loader-created association, immutable across model variants."""

    __slots__ = ("_windows", "_profile", "_assessments", "_assessment_pins", "_provenance", "_sha256", "_sealed")

    def __init__(self, windows, profile_hash, assessments, provenance, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError("authorization admission requires a protected source loader")
        object.__setattr__(self, "_windows", MappingProxyType(dict(windows)))
        object.__setattr__(self, "_profile", profile_hash)
        object.__setattr__(self, "_assessments", MappingProxyType(dict(assessments)))
        object.__setattr__(self, "_assessment_pins", MappingProxyType({key: _assessment_digest(value) for key, value in assessments.items()}))
        object.__setattr__(self, "_provenance", _bytes(provenance))
        object.__setattr__(self, "_sha256", _digest({
            "profile_sha256": profile_hash,
            "windows": [[family, index, digest] for (family, index), digest in sorted(windows.items())],
            "assessments": {key: value.to_dict() for key, value in sorted(assessments.items())},
            "provenance": provenance}))
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        raise AttributeError("authorization admission is immutable")

    @property
    def assessments_by_event(self):
        return self._assessments

    @property
    def provenance(self):
        return json.loads(self._provenance)

    @property
    def snapshot_sha256(self):
        return self._sha256


def verified_context_admission(records, profile, assessments_by_event, provenance):
    """Called AFTER a V2 loader independently replays protected source evidence.

    A signature alone is insufficient: the loader must additionally verify the
    actual authenticated session/peer, action, server epoch, first receipt and
    association with every supplied event. Unknown contexts remain typed
    unavailable assessments, rather than invented authenticated identities.
    """
    policy = _contract(profile)
    windows, event_ids = _inventory(records)
    if not isinstance(assessments_by_event, dict) or set(assessments_by_event) != event_ids:
        raise ValueError("complete per-event verified authorization association required")
    for assessment in assessments_by_event.values():
        if (not isinstance(assessment, ContextAssessment)
                or assessment.issuer_id != policy["issuer_id"]
                or assessment.public_key_sha256 != policy["public_key_sha256"]):
            raise ValueError("recomputed pinned authorization assessments required")
    if not isinstance(provenance, dict) or not provenance:
        raise ValueError("protected source association provenance required")
    return ContextAdmission(windows, _digest(profile), assessments_by_event, provenance, _token=_TOKEN)


def admit_authorization_windows(records, profile, snapshot=None):
    """Refuse forged context or changed inputs BEFORE normalization/features."""
    required = isinstance(profile, dict) and "native_authorization_contract" in profile
    if not required and snapshot is None:
        return {"required": False, "applicable": True, "snapshot_sha256": None}
    _contract(profile)
    if not isinstance(snapshot, ContextAdmission):
        raise ValueError("authorization evidence requires the independently verified source loader")
    windows, event_ids = _inventory(records)
    if (dict(snapshot._windows) != windows or snapshot._profile != _digest(profile)
            or set(snapshot.assessments_by_event) != event_ids):
        raise ValueError("authorization snapshot does not bind these exact windows and profile")
    if any(_assessment_digest(value) != snapshot._assessment_pins[key]
           for key, value in snapshot.assessments_by_event.items()):
        raise ValueError("authorization assessment no longer matches admitted source evidence")
    return {"required": True, "applicable": True, "snapshot_sha256": snapshot.snapshot_sha256,
            "windows": len(windows), "events": len(event_ids)}


def assess_state_source_support(record, candidate_state, profile):
    """Minimum source prerequisites for the explicit V2 deployment only.

    A bounded uname/inventory operation is not an observation of HTTP/network
    reconnaissance. Successful native mTLS is not a failed IAM credential
    attempt. These negative checks never assign a state or prove attack intent;
    normal traffic can satisfy them and still needs model calibration.
    """
    if not isinstance(profile, dict) or "native_authorization_contract" not in profile:
        return None
    events = record.get("events", [])
    reason = None
    if candidate_state == 1 and not any(event.get("source") in {"http", "api", "flow", "conn"} for event in events):
        reason = "missing_reconnaissance_source_observation"
    if candidate_state == 2 and not any(event.get("source") == "auth" and
            event.get("operation") == "auth_attempt" and event.get("result") == "failure" for event in events):
        reason = "missing_failed_iam_observation"
    return {"required": candidate_state in {1, 2}, "applicable": reason is None,
            "candidate_state": candidate_state, "reasons": [reason] if reason else [],
            "interpretation": "necessary observation type only; neither positive attack support nor benign intent"}
