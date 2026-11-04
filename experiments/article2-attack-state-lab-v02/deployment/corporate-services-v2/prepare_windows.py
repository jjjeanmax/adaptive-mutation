"""Re-admit pinned V2 API sessions/authorization before windows or features."""
from __future__ import annotations

import argparse
import copy
import math
from pathlib import Path
import sys

import api_contract as contract
import capture_observations_v2 as capture
import corporate_api_v2 as producer

if str(contract.LAB) not in sys.path:
    sys.path.insert(0, str(contract.LAB))
from enterprise_context import build_windows

INPUT_KIND = "independently_pinned_api_authorization_preparation_inputs_v2"


def pinned(path, expected, maximum=capture.MAX_BYTES):
    if not isinstance(expected, str) or not contract.SHA.fullmatch(expected):
        raise ValueError("independent SHA256 pin required")
    raw = capture.read(path, maximum)
    if contract.digest(raw) != expected:
        raise ValueError("pinned source body changed")
    return raw


def _profile(raw, issuer, public_key_sha256):
    profile = contract.strict_json(raw)
    if not isinstance(profile, dict):
        raise ValueError("enterprise profile required")
    required = profile.get("native_authorization_contract")
    contract.fields(required, {"schema_version", "mode", "issuer_id", "public_key_sha256"})
    if (required["schema_version"] != 1 or required["mode"] != contract.authz.DUAL_USE_MODE
            or required["issuer_id"] != issuer or required["public_key_sha256"] != public_key_sha256):
        raise ValueError("profile does not enroll the independent context issuer")
    return profile


def load_capture(root, expected_sha, *, source_pins, issuer_id, public_key_sha256):
    root = capture.canonical(root, directory=True)
    raw = pinned(root / "manifest.json", expected_sha, 262144)
    manifest = contract.strict_json(raw)
    contract.fields(manifest, {"schema_version", "kind", "producer", "pins", "unit", "source_directory", "dropped_incomplete_tail_bytes",
        "operator_timing", "clock_samples", "clock_mapping", "reference_received_epoch", "transport", "files_sha256"})
    if (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 2
            or manifest["kind"] != "readonly_api_authorization_source_snapshot_v2" or manifest["unit"] != capture.UNIT
            or manifest["pins"] != source_pins):
        raise ValueError("unapproved capture kind/revision")
    contract.fields(source_pins, {"producer_sources", "capture_source_sha256"})
    if source_pins != {"producer_sources": producer.source_hashes(), "capture_source_sha256": contract.digest(Path(capture.__file__).read_bytes())}:
        raise ValueError("V2 source version not separately enrolled in this adapter")
    contract.validate_metadata(manifest["producer"], source_pins["producer_sources"])
    metadata = manifest["producer"]
    expected_dir = capture.LOG_PARENT / metadata["case_id"] / metadata["producer_id"]
    if manifest["source_directory"] != expected_dir.as_posix():
        raise ValueError("wrong protected source path")
    mapping, received = capture.validate_acquisition(manifest["clock_samples"], manifest["operator_timing"])
    if manifest["clock_mapping"] != mapping:
        raise ValueError("clock mapping is not backed by original measurements")
    if manifest["reference_received_epoch"] != received:
        raise ValueError("first complete acquisition receipt was replaced")
    transport = manifest["transport"]
    contract.fields(transport, {"route", "host_key_fingerprints", "agent_forwarding"})
    if transport["route"] != [capture.SOC, capture.TARGET] or transport["agent_forwarding"] is not False:
        raise ValueError("unapproved capture transport")
    keys = transport["host_key_fingerprints"]
    if set(keys) != {capture.SOC, capture.TARGET} or any(not isinstance(v, str) or not __import__("re").fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", v) for v in keys.values()):
        raise ValueError("SSH custody missing")
    if (set(manifest["files_sha256"]) != capture.FILES or {item.name for item in root.iterdir()} != capture.FILES | {"manifest.json"}
            or type(manifest["dropped_incomplete_tail_bytes"]) is not int or manifest["dropped_incomplete_tail_bytes"] < 0):
        raise ValueError("unexpected or incomplete capture inventory")
    bodies = {name: pinned(root / name, digest) for name, digest in manifest["files_sha256"].items()}
    if contract.strict_json(bodies["producer.json"]) != metadata or (bodies["requests.jsonl"] and not bodies["requests.jsonl"].endswith(b"\n")):
        raise ValueError("capture metadata/journal prefix mismatch")
    registry = contract.authz.verify_registry(bodies["registry.json"], bodies["issuer.pub"], expected_issuer=issuer_id,
        expected_public_key_sha256=public_key_sha256)
    rows = [contract.strict_json(line) for line in bodies["requests.jsonl"].splitlines()]
    admitted = contract.admit_rows(rows, metadata, registry, expected_sources=source_pins["producer_sources"])
    bodies["manifest.json"] = raw
    return manifest, admitted, bodies


def assemble(specification, *, window_seconds=1.0):
    contract.fields(specification, {"schema_version", "kind", "profile", "profile_sha256", "issuer_id", "public_key_sha256",
                                     "reference_epoch", "source_pins", "captures"})
    if type(specification["schema_version"]) is not int or specification["schema_version"] != 2 or specification["kind"] != INPUT_KIND:
        raise ValueError("independently pinned V2 preparation index required")
    origin = contract.finite(specification["reference_epoch"])
    width = contract.finite(window_seconds)
    if width <= 0 or not isinstance(specification["captures"], list) or not 1 <= len(specification["captures"]) <= 128:
        raise ValueError("positive windows and bounded ordered captures required")
    profile_raw = pinned(specification["profile"], specification["profile_sha256"], 262144)
    profile = _profile(profile_raw, specification["issuer_id"], specification["public_key_sha256"])
    payloads = {"profile.json": profile_raw}
    custody, events, bindings, assessments = [], [], [], {}
    metadata = prior_rows = prior_receipt = prior_transport = None
    total = 0
    for index, item in enumerate(specification["captures"]):
        contract.fields(item, {"directory", "manifest_sha256"})
        manifest, admitted, bodies = load_capture(item["directory"], item["manifest_sha256"], source_pins=specification["source_pins"],
            issuer_id=specification["issuer_id"], public_key_sha256=specification["public_key_sha256"])
        rows = [row for row, _ in admitted]
        received = manifest["reference_received_epoch"]
        if metadata is None:
            metadata, prior_transport = manifest["producer"], manifest["transport"]
        elif metadata != manifest["producer"] or prior_transport != manifest["transport"]:
            raise ValueError("case/producer/registry/SSH custody changed")
        if prior_receipt is not None and received <= prior_receipt:
            raise ValueError("original first receipt order must increase")
        if prior_rows is not None and rows[:len(prior_rows)] != prior_rows:
            raise ValueError("source prefix changed or shrank")
        offset = manifest["clock_mapping"]["target_to_reference_offset_s"]
        for row, computed in admitted[len(prior_rows or []):]:
            access, session = row["access"], row["session_after"]
            occurred = access["time"] + offset
            if occurred < origin or received < occurred:
                raise ValueError("actual mapped occurrence/receipt is impossible; no retiming permitted")
            for key, assessment in computed.items():
                event_id = "api-v2-" + contract.digest((key + "|" + contract.evidence_ref(metadata["producer_id"], access["request_id"])).encode())[:32]
                event = {"event_id": event_id, "source": "http" if key == "http" else "auth", "sensor_id": access["sensor_id"],
                         "request_id": access["request_id"], "session_id": session["session_id"] if session else access["request_id"],
                         "occurred_epoch": occurred, "occurred_s": occurred - origin, "received_s": received - origin,
                         "run_start_epoch": origin, "operation": "http_request" if key == "http" else "auth_attempt",
                         "target": contract.ASSET, "asset_id": contract.ASSET, "subject_id": access["remote_addr"],
                         "peer_ip": access["remote_addr"], "source_context": {}}
                if key == "http":
                    event.update(route=access["uri"], method=access["request_method"], status=access["status"],
                        result="success" if access["status"] < 400 else "denied", bytes=access["body_bytes_sent"], latency_ms=access["request_time"] * 1000)
                    if "http_x_forwarded_for" in access:event["forwarded_for"] = access["http_x_forwarded_for"]
                else:
                    event.update(route="/api/login", method="POST", result=row["authentication"]["result"],
                                 object_id=row["authentication"]["attempted_account"])
                events.append(event);assessments[event_id] = assessment
                if session is not None:
                    context = assessment.source_context
                    binding = {"verified": True, "authority": "application", "namespace": contract.NAMESPACE,
                        "issuer_sensor_id": access["sensor_id"], "server_session_id": session["session_id"],
                        "selector": {"event_id": event_id, "sensor_id": access["sensor_id"]},
                        "valid_from_epoch": occurred, "valid_until_epoch": math.nextafter(occurred + access["request_time"], math.inf)}
                    if session["principal"] is not None and assessment.available:
                        binding.update(entity_kind="authenticated_session", principal_id=assessment.to_dict()["principal_id"],
                            source_context=context, authentication_proof={"method": "ldap_session", "sensor_id": access["sensor_id"],
                                                                         "evidence_ref": session["authentication_ref"]})
                    else:
                        binding.update(entity_kind="server_session", source_context={"identity_verified": False, "principal_type": "unknown"})
                    bindings.append(binding)
        prefix = f"captures/{index:03d}"
        for name, raw in bodies.items():payloads[prefix + "/" + name] = raw
        total += sum(map(len, bodies.values()))
        if total > 128 * 1024 * 1024:
            raise ValueError("bounded preparation volume exceeded")
        custody.append({"prefix": prefix, "manifest_sha256": item["manifest_sha256"]})
        prior_rows, prior_receipt = rows, received
    if not events:
        raise ValueError("no measured observations")
    windows = build_windows(events, window_seconds=width, identity_enrichment={"bindings": bindings}, trusted_proxies=(contract.PROXY + "/32",))
    for window in windows:window["run_start_epoch"] = origin
    # These derived bodies are checked against recomputation on every load.
    payloads.update({"events.jsonl": b"".join(contract.encode(e) + b"\n" for e in events),
                     "bindings.json": contract.encode({"bindings": bindings}) + b"\n",
                     "windows.jsonl": b"".join(contract.encode(w) + b"\n" for w in windows)})
    manifest = {"schema_version": 2, "kind": contract.KIND, "source_pins": specification["source_pins"],
        "issuer_id": specification["issuer_id"], "public_key_sha256": specification["public_key_sha256"],
        "run_start_epoch": origin, "window_seconds": width, "captures": custody,
        "profile_sha256": specification["profile_sha256"], "event_count": len(events), "window_count": len(windows),
        "ground_truth_used": False, "model_fitted": False, "first_receipt_preserved": True,
        "future_identity_enrichment_used": False, "continuous_sensor_delivery": False,
        "files_sha256": {name: contract.digest(raw) for name, raw in payloads.items()}}
    return windows, profile, manifest, payloads, assessments


def _admission(windows, profile, manifest, assessments):
    from authorization_evidence import verified_context_admission
    return verified_context_admission(windows, profile, assessments, {"kind": contract.KIND,
        "files_sha256": manifest["files_sha256"], "captures": manifest["captures"]})


def prepare(input_index, input_index_sha256, output, *, window_seconds=1.0):
    specification = contract.strict_json(pinned(input_index, input_index_sha256, 262144))
    windows, profile, manifest, payloads, assessments = assemble(specification, window_seconds=window_seconds)
    _admission(windows, profile, manifest, assessments)
    output = capture.private_output(output)
    output.mkdir(mode=0o700)
    for name, raw in {**payloads, "manifest.json": contract.encode(manifest) + b"\n"}.items():
        path = output / name;path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    return {"manifest_sha256": contract.digest((output / "manifest.json").read_bytes()),
            "windows_sha256": manifest["files_sha256"]["windows.jsonl"], "event_count": len(assessments), "window_count": len(windows)}


def load_prepared(root, manifest_sha256, *, expected_inventory=None, expected_windows_sha256=None):
    root = capture.canonical(root, directory=True)
    manifest = contract.strict_json(pinned(root / "manifest.json", manifest_sha256, 262144))
    required = {"schema_version", "kind", "source_pins", "issuer_id", "public_key_sha256", "run_start_epoch", "window_seconds", "captures",
                "profile_sha256", "event_count", "window_count", "ground_truth_used", "model_fitted", "first_receipt_preserved",
                "future_identity_enrichment_used", "continuous_sensor_delivery", "files_sha256"}
    contract.fields(manifest, required)
    if manifest["schema_version"] != 2 or manifest["kind"] != contract.KIND:
        raise ValueError("wrong prepared API kind")
    inventory = manifest["files_sha256"]
    if not isinstance(inventory, dict) or expected_inventory is not None and inventory != expected_inventory:
        raise ValueError("independently reserved payload inventory mismatch")
    actual = set()
    for path in root.rglob("*"):
        capture.canonical(path, directory=path.is_dir())
        if path.is_file():actual.add(path.relative_to(root).as_posix())
    if actual != set(inventory) | {"manifest.json"}:
        raise ValueError("unexpected prepared payloads")
    for name, digest in inventory.items():
        if not isinstance(name, str) or Path(name).is_absolute() or "\\" in name or any(p in {"", ".", ".."} for p in name.split("/")):
            raise ValueError("unsafe payload path")
        pinned(root / name, digest)
    if expected_windows_sha256 is not None and inventory.get("windows.jsonl") != expected_windows_sha256:
        raise ValueError("independent window pin mismatch")
    specifications = []
    for item in manifest["captures"]:
        contract.fields(item, {"prefix", "manifest_sha256"})
        if item["prefix"] != f"captures/{len(specifications):03d}":
            raise ValueError("capture prefix inventory mismatch")
        specifications.append({"directory": str(root / item["prefix"]), "manifest_sha256": item["manifest_sha256"]})
    specification = {"schema_version": 2, "kind": INPUT_KIND, "profile": str(root / "profile.json"),
        "profile_sha256": manifest["profile_sha256"], "issuer_id": manifest["issuer_id"], "public_key_sha256": manifest["public_key_sha256"],
        "reference_epoch": manifest["run_start_epoch"], "source_pins": manifest["source_pins"], "captures": specifications}
    windows, profile, rebuilt, payloads, assessments = assemble(specification, window_seconds=manifest["window_seconds"])
    if rebuilt != manifest:
        raise ValueError("prepared source admission or windows changed")
    for name, raw in payloads.items():
        if capture.read(root / name) != raw:
            raise ValueError("derived observations/bindings/windows disagree with raw proof")
    return windows, profile, None, manifest, _admission(windows, profile, manifest, assessments)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-index", type=Path, required=True);parser.add_argument("--input-index-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True);parser.add_argument("--window-seconds", type=float, default=1.)
    args = parser.parse_args()
    print(contract.encode(prepare(args.input_index, args.input_index_sha256, args.output, window_seconds=args.window_seconds)).decode())


if __name__ == "__main__":main()
