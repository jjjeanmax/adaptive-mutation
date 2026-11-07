"""Bridge from native source evidence to correspondence evidence (draft, declared registry only).

Native observations of lab02 (inventory, child-open, local collection, parent
connection) prove those operations. They do not by themselves prove the
acquisition or use of an e/s correspondence and its version. This module turns
a native observation into correspondence evidence ONLY through an explicit,
versioned registry entry (native kind + target scope -> resource, evidence kind,
dependencies) and ONLY when the observation carries the observed versions the
dependencies require. Everything else stays ``unresolved`` and never enters D(a).

The same registry resolves the V4 ``target_scope_id`` into the consumer's resource
targets; r04 resource names are never assumed to be V4 scope ids.
"""
from __future__ import annotations

import copy

BRIDGE_VERSION = "lab03-native-bridge-v3-draft"
NATIVE_KINDS = ("inventory", "child_open", "collection", "parent_connection")
EVIDENCE_KINDS = ("acquire", "use")
VERSION_FIELDS = {"e": "endpoint_version", "s": "binding_version"}


def registry(version, scopes, bridges):
    """Validate and freeze an explicit resource/dependency/version registry."""
    if not isinstance(version, str) or not version:
        raise ValueError("registry version required")
    if not isinstance(scopes, dict) or not all(isinstance(k, str) and isinstance(v, list) and all(isinstance(r, str) for r in v)
                                               for k, v in scopes.items()):
        raise ValueError("scopes must map target_scope_id -> list of resource ids")
    entries = []
    for b in bridges:
        if not isinstance(b, dict):
            raise ValueError("bridge entries must be dicts")
        if b.get("native_kind") not in NATIVE_KINDS or b.get("evidence") not in EVIDENCE_KINDS:
            raise ValueError("bridge entry needs a known native_kind and evidence kind")
        if not isinstance(b.get("target_scope_id"), str) or not isinstance(b.get("resource_id"), str):
            raise ValueError("bridge entry needs target_scope_id and resource_id")
        deps = b.get("dependencies")
        if not isinstance(deps, list) or not deps or not all(d in VERSION_FIELDS for d in deps):
            raise ValueError("bridge entry needs dependencies among e/s")
        if b.get("version_source") != "event_observed_versions":
            raise ValueError("only event_observed_versions is an admissible version source in this draft")
        entries.append({"native_kind": b["native_kind"], "target_scope_id": b["target_scope_id"], "resource_id": b["resource_id"],
                        "evidence": b["evidence"], "dependencies": sorted(set(deps)), "version_source": "event_observed_versions"})
    return {"version": version, "bridge_version": BRIDGE_VERSION, "scopes": copy.deepcopy(scopes), "bridges": entries}


def scope_targets(reg, target_scope_id):
    """Resource targets of a V4 target scope, or None when the scope is not registered."""
    if not isinstance(target_scope_id, str):
        return None
    targets = reg["scopes"].get(target_scope_id)
    return list(targets) if targets else None


def bridge_native(native_events, reg, cutoff_s):
    """Translate native observations into correspondence evidence; unmapped ones stay unresolved."""
    events, unresolved = [], []
    for raw in native_events or []:
        eid = raw.get("event_id") if isinstance(raw, dict) else None
        if not isinstance(raw, dict) or not isinstance(eid, str):
            unresolved.append({"event_id": eid, "reason": "malformed_native_event"})
            continue
        received = raw.get("received_s")
        if not isinstance(received, (int, float)) or isinstance(received, bool) or received > cutoff_s:
            unresolved.append({"event_id": eid, "reason": "not_received_before_cutoff"})
            continue
        if raw.get("status") != "ok":
            unresolved.append({"event_id": eid, "reason": "native_operation_not_successful"})
            continue
        entry = next((b for b in reg["bridges"] if b["native_kind"] == raw.get("kind")
                      and b["target_scope_id"] == raw.get("target_scope_id")), None)
        if entry is None:
            unresolved.append({"event_id": eid, "reason": "no_bridge_entry", "kind": raw.get("kind"),
                               "target_scope_id": raw.get("target_scope_id")})
            continue
        observed = raw.get("observed_versions") if isinstance(raw.get("observed_versions"), dict) else {}
        missing = [d for d in entry["dependencies"] if observed.get(VERSION_FIELDS[d]) in (None, "")]
        if missing:
            unresolved.append({"event_id": eid, "reason": "version_unavailable:" + ",".join(missing)})
            continue
        resource = entry["resource_id"]
        event = {"event_id": "bridge:" + eid, "source": "native_bridge", "occurred_s": raw.get("occurred_s", received),
                 "received_s": received, "status": 200, "resource_id": resource, "target": "native",
                 "session_key": raw.get("session_key"),
                 # the source epoch travels with the event: entity binding rejects another epoch of the same SID
                 "session_source_epoch": raw.get("session_source_epoch", raw.get("source_epoch")),
                 "bridge": {"bridge_version": BRIDGE_VERSION, "registry_version": reg["version"], "native_event_id": eid,
                            "native_kind": raw.get("kind"), "target_scope_id": raw.get("target_scope_id"),
                            "evidence": entry["evidence"], "dependencies": entry["dependencies"]}}
        versions = {VERSION_FIELDS[d]: observed[VERSION_FIELDS[d]] for d in entry["dependencies"]}
        if entry["evidence"] == "acquire":
            event.update({"access_path": "catalog", "method": "GET", "path": "/catalog/" + resource,
                          "advertised": {"resource_id": resource, **versions}})
        else:
            event.update({"access_path": "direct", "method": "POST", "path": "/work/" + resource, **versions})
        events.append(event)
    return {"bridge_version": BRIDGE_VERSION, "registry_version": reg["version"], "events": events, "unresolved": unresolved}
