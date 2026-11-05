"""Continuous-prefix native proof projection; no deployment, stimulus or labels.

Only already received signed Journal/audit bytes enter the legacy native proof
mapper. The internal capture-slice dictionary is a compatibility view of actual
contiguous spans, never a serialized claim that a legacy capture took place.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import math
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[2]
for directory in (LAB, LAB / "deployment/native-state-sensor-v2", LAB / "deployment/continuous-monitor-r08"):
    if str(directory) not in sys.path:sys.path.insert(0, str(directory))
import authz_context
import cmr08_contract as monitor
import native_v2_contract as v2
import native_v2_context as context

PUBLIC_NAMES = {"native-transport.json", "signed-registry.json", "issuer.pub", "context-enrollment.json"}
PUBLIC_PATHS = {"native-transport.json": str(v2.TRANSPORT), "signed-registry.json": str(v2.REGISTRY),
                "issuer.pub": str(v2.PUBLIC_KEY), "context-enrollment.json": str(v2.CONFIG)}
LIMITATIONS = {"source_behaviour_completeness_not_proved", "continuous_state_path_not_observable",
               "journal_initial_anchor_missing"}


def require(test, reason):
    if not test:raise ValueError(reason)


def finite(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0, "finite original reference epoch required")
    return float(value)


def closed(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields), "closed continuous-native evidence schema required")


def acquisition(value, *, clock_id, asset, boot):
    before, received = finite(value["reference_before_epoch"]), finite(value["reference_received_epoch"])
    duration = value["qpc_duration_ns"]
    require(value["reference_clock_id"] == clock_id and value["asset_id"] == asset and
            value["boot_id"].replace("-", "") == boot.replace("-", ""), "independent acquisition clock/asset/boot mismatch")
    require(type(duration) is int and duration >= 0 and before <= received and
            abs(received-before-duration/1e9) <= .05, "original acquisition clock discontinuity")
    return received


@dataclass
class Publication:
    manifest: dict
    registry: object
    enrollment: dict
    native_enrollment: dict
    available_epoch: float
    clocks: list
    provenance: dict


def read_publication(files, receipt_raw, clock_pairs, profile, clock_id):
    require(set(files) == PUBLIC_NAMES | {"publication.json"}, "exact public native publication inventory required")
    manifest = v2.strict_json(files["publication.json"])
    closed(manifest, {"schema_version", "kind", "asset_id", "boot_id", "kernel_clock_ticks", "files_sha256",
                      "protected_custody_before", "protected_custody_after"})
    require(manifest["schema_version"] == 1 and manifest["kind"] == "root_native_publication_snapshot_r08b" and
            manifest["asset_id"] in v2.ASSETS and type(manifest["kernel_clock_ticks"]) is int and
            manifest["kernel_clock_ticks"] > 0, "public native publication version/asset/clock ticks mismatch")
    require(set(manifest["files_sha256"]) == PUBLIC_NAMES and
            manifest["protected_custody_before"] == manifest["protected_custody_after"] and
            set(manifest["protected_custody_before"]) == PUBLIC_NAMES, "public native publication changed or lacks custody")
    for name in PUBLIC_NAMES:
        raw = files[name];meta = manifest["protected_custody_before"][name]
        closed(meta, {"path", "uid", "gid", "mode", "device", "inode", "bytes", "sha256"})
        require(meta["path"] == PUBLIC_PATHS[name] and type(meta["uid"]) is int and meta["uid"] == 0 and
                type(meta["mode"]) is int and meta["mode"] in {0o640, 0o644} and
                all(type(meta[k]) is int and meta[k] >= 0 for k in ("gid", "device", "inode", "bytes")) and
                meta["bytes"] == len(raw) and meta["sha256"] == v2.sha(raw) == manifest["files_sha256"][name],
                "actual protected public native file custody/pin mismatch")
    asset, boot = manifest["asset_id"], manifest["boot_id"]
    receipt = v2.strict_json(receipt_raw)
    closed(receipt, {"schema_version", "kind", "reference_clock_id", "asset_id", "boot_id", "files"})
    require(receipt["schema_version"] == 1 and receipt["kind"] == "first_complete_native_publication_acquisition_r08b"
            and set(receipt["files"]) == set(files), "actual original publication acquisition inventory required")
    times = []
    for name, row in receipt["files"].items():
        closed(row, {"sha256", "bytes", "reference_before_epoch", "reference_received_epoch", "qpc_duration_ns"})
        require(row["sha256"] == v2.sha(files[name]) and row["bytes"] == len(files[name]), "publication acquisition bytes mismatch")
        times.append(acquisition({**row, **{k: receipt[k] for k in ("reference_clock_id", "asset_id", "boot_id")}},
                                 clock_id=clock_id, asset=asset, boot=boot))
    enrollment = v2.validate_enrollment(v2.strict_json(files["context-enrollment.json"]))
    native = v2.load_base("contract.py").validate_config(v2.strict_json(files["native-transport.json"]))
    require(enrollment["asset_id"] == native["asset_id"] == asset and native["uid"] == 62020,
            "actual enrolled native UID/asset mismatch")
    policy = profile["native_authorization_contract"]
    require(enrollment["issuer_id"] == policy["issuer_id"] and enrollment["public_key_sha256"] == policy["public_key_sha256"],
            "public issuer enrollment differs from protected profile")
    registry = authz_context.verify_registry(files["signed-registry.json"], files["issuer.pub"],
        expected_issuer=policy["issuer_id"], expected_public_key_sha256=policy["public_key_sha256"])
    native_enrollment = {k: native[k] for k in ("asset_id", "uid", "python_executable", "fixture_sha256", "allowed_peers")}
    native_enrollment["clock_ticks"] = manifest["kernel_clock_ticks"]
    clocks = read_clocks(clock_pairs, clock_id=clock_id, asset=asset, boot=boot)
    return Publication(manifest, registry, enrollment, native_enrollment, max(times), clocks,
        {"publication_sha256": v2.sha(files["publication.json"]), "receipt_sha256": v2.sha(receipt_raw),
         "public_context_first_complete_epoch": max(times)})


def read_clocks(clock_pairs, *, clock_id, asset, boot):
    require(isinstance(clock_pairs, list) and 1 <= len(clock_pairs) <= 150, "bounded independent clock capsule list required")
    clocks, seen = [], set()
    for clock_raw, clock_receipt_raw in clock_pairs:
        clock = v2.strict_json(clock_raw)
        measured = v2.load_base("evidence.py").clock_calibration(clock, asset, boot)
        clock_receipt = v2.strict_json(clock_receipt_raw)
        closed(clock_receipt, {"schema_version", "kind", "reference_clock_id", "asset_id", "boot_id", "clock_sha256",
                              "reference_before_epoch", "reference_received_epoch", "qpc_duration_ns"})
        pin = v2.sha(clock_raw)
        require(clock_receipt["schema_version"] == 1 and clock_receipt["kind"] == "independent_measured_clock_acquisition_r08b"
                and clock_receipt["clock_sha256"] == pin and pin not in seen, "independent clock acquisition pin mismatch/replay")
        seen.add(pin)
        clock_received = acquisition(clock_receipt, clock_id=clock_id, asset=asset, boot=boot)
        require(all(finite(s["reference_after_epoch"]) <= clock_received for s in clock["samples"]),
                "future clock samples cannot be available before their actual acquisition")
        clocks.append({"calibration": clock, "measured": measured, "available_epoch": clock_received,
            "clock_sha256": pin, "clock_receipt_sha256": v2.sha(clock_receipt_raw)})
    clocks.sort(key=lambda item: (item["available_epoch"], item["clock_sha256"]))
    return clocks


def select_clock(publication, start, end):
    """Earliest ACTUALLY acquired calibration covering this proof's raw interval."""
    choices = [item for item in publication.clocks if item["measured"]["valid_raw_start_epoch"] <= start <= end
               <= item["measured"]["valid_raw_end_epoch"]]
    require(bool(choices), "native positive proof has no independently measured clock scope")
    return choices[0]


def journal_row(record):
    groups = {}
    for item in record["fields_base64"]:
        key, delimiter, raw = monitor.decode64(item, monitor.MAX_RECORD).partition(b"=")
        require(bool(delimiter), "journal field delimiter missing")
        groups.setdefault(key, []).append(raw)
    unit = groups.get(b"_SYSTEMD_UNIT", [])
    require(len(unit) == 1, "unique trusted journal unit required")
    if unit[0] != v2.UNIT.encode():return None
    identifier = groups.get(b"SYSLOG_IDENTIFIER", [])
    if v2.IDENTIFIER.encode() not in identifier:return None
    require(identifier == [v2.IDENTIFIER.encode()], "ambiguous native journal identifier")
    require(all(len(values) == 1 for values in groups.values()), "ambiguous native journal fields")
    row = {key.decode("ascii"): values[0].decode("utf8") for key, values in groups.items()}
    row.update(__CURSOR=record["cursor"], __REALTIME_TIMESTAMP=str(record["realtime_us"]))
    require(row.get("_BOOT_ID", "").replace("-", "") == record["boot_id"].replace("-", ""), "raw journal boot identity mismatch")
    return row


def prefix_source(publication, rows, audit_raw, capture_view, *, received, manifest_sha, resolved_cursors=()):
    """Project positive facts only, retaining unresolved native records explicitly."""
    base = v2.load_base("evidence.py")
    parsed = base.parse_audit(audit_raw[:audit_raw.rfind(b"\n")+1].decode("utf8").split("\n"))
    projected, envelopes, auths, issuers, refs = [], {}, {}, {}, {}
    for original in rows:
        envelope = v2.strict_json(original["MESSAGE"])
        context.fields(envelope, {"schema_version", "producer", "asset_id", "native", "registry_reference", "authenticator",
                                 "operation_observation", "producer_assessment", "selected_outgoing_certificate_sha256"})
        require(envelope["schema_version"] == 2 and envelope["producer"] == v2.PRODUCER and
                envelope["asset_id"] == publication.manifest["asset_id"] and
                envelope["registry_reference"] == v2.registry_reference(publication.registry), "actual native producer/publication mismatch")
        row = {**original, "SYSLOG_IDENTIFIER": "lab02-native-state", "MESSAGE": v2.canonical(envelope["native"]).decode()}
        native = base.validate_journal(row, publication.native_enrollment)
        key = tuple(native[k] for k in ("boot_id", "process_ref", "session_id"))
        projected.append(row);envelopes[original["__CURSOR"]] = (envelope, original, key)
        if native["operation"] == "authentication" and native["result"] == "success":
            require(key not in auths, "ambiguous actual native authenticator")
            auths[key] = envelope
            refs[key] = "journal-auth-v2-" + v2.sha(v2.canonical({"cursor": original["__CURSOR"], "boot": native["boot_id"], "asset": publication.manifest["asset_id"]}))
            issuers[key] = "native-mtls-issuer-v2-" + v2.sha(v2.canonical([publication.manifest["asset_id"], native["boot_id"], v2.UNIT, native["process_ref"]]))
    facts, proofs, associations, pending, resolved, clocks_by_event = [], [], {}, [], set(), {}
    for row in projected:
        if row["__CURSOR"] in resolved_cursors:continue
        envelope, original, key = envelopes[row["__CURSOR"]];native = envelope["native"]
        auth = auths.get(key)
        if auth is None:
            pending.append(row["__CURSOR"]);continue
        peer = auth["native"]["peer_certificate_sha256"]
        expected_auth = {"method": "mutual_tls", "peer_certificate_sha256": peer, "server_session_id": native["session_id"],
                         "authentication_record_key": v2.auth_key(native, peer)}
        target, operation = v2.action(native, publication.manifest["asset_id"])
        observation = {"asset_id": target, "operation": operation, "server_epoch": native["occurred_epoch"]}
        assessment = authz_context.assess_context(publication.registry, peer_certificate_sha256=peer, **observation)
        require(envelope["authenticator"] == expected_auth and envelope["operation_observation"] == observation and
                envelope["producer_assessment"] == assessment.to_dict(), "independent native TLS/registry context recomputation differs")
        auth_cursor = next(cursor for cursor, (env, _, _) in envelopes.items() if env is auth)
        selected = [item for item in projected if item["__CURSOR"] in {auth_cursor, row["__CURSOR"]}]
        try:
            # The raw interval covers this actual authenticator, operation and
            # the source frame completing its independent kernel proof. It is
            # never stretched to the whole eventual campaign.
            clock = select_clock(publication, min(auth["native"]["occurred_epoch"], native["occurred_epoch"],
                                                  capture_view["current_frame_start_epoch"]),
                                 max(native["occurred_epoch"], capture_view["native_end_epoch"]))
            candidates, proof_rows = base.project(selected, parsed, publication.native_enrollment, clock["calibration"],
                                                   include_collection=True, capture_context=capture_view)
        except ValueError:
            pending.append(row["__CURSOR"]);continue
        resolved.add(row["__CURSOR"])
        by_id = {proof["event_id"]: proof for proof in proof_rows if "event_id" in proof}
        for fact in candidates:
            proof = by_id[fact["event_id"]]
            if proof["journal_cursor"] != row["__CURSOR"]:continue
            facts.append(fact);proofs.append(proof)
            clocks_by_event[fact["event_id"]] = clock
            associations[fact["event_id"]] = {"envelope": envelope, "journal": original, "auth_key": key,
                "transport_assessment": assessment, "actual_authentication_ref": refs[key],
                "actual_issuer_sensor_id": issuers[key], "actual_transport_certificate_sha256": peer,
                "original_raw_journal_sha256": v2.sha(v2.canonical(original))}
    source = context.ObservedSource({}, {"asset_id": publication.manifest["asset_id"], "boot_id": publication.manifest["boot_id"]},
        manifest_sha, publication.registry, publication.enrollment, received, publication.provenance["receipt_sha256"],
        {}, facts, proofs, associations, auths, issuers, refs)
    return source, pending, resolved, clocks_by_event
