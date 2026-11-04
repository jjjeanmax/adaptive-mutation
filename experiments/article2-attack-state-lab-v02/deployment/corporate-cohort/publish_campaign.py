"""Publish one future authorization interval for the ordered 39-case series.

No activation, traffic, new identity/key, past-capture input or original write.
Default invocation plans only; explicit apply is restricted to existing EVE root.
"""
from __future__ import annotations

import argparse
import base64
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("cohort_campaign_schedule", HERE/"reschedule_registries.py")
schedule = importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(schedule)
materials, authz = schedule.materials, schedule.authz
CASE_ORDER = tuple(f"{split}-{number:02d}" for split in materials.SPLITS for number in range(1, 14))
MODE = "ordered_cases_shared_authorization_window"


def plan():
    return {"status": "plan_only_no_writes", "schedule_mode": MODE, "case_order": list(CASE_ORDER),
        "validity_seconds": 3600, "new_identities_or_keys": 0, "original_materials_modified": False,
        "historical_capture_inputs_or_changes": False, "activation_or_traffic_performed": False,
        "no_concurrent_case_observations": True, "output_pattern": "/root/lab02-cohort-campaign-YYYYMMDDTHHMMSSZ"}


def _publish_checked(root, output, manifest_pin, *, start_epoch, issued_epoch, openssl, inspected):
    root, output = Path(root), Path(output)
    if (not output.is_absolute() or output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent
            or root == output or output in root.parents or root in output.parents):
        raise ValueError("new separate canonical campaign directory required")
    if (any(type(v) not in (int, float) or not math.isfinite(v) for v in (start_epoch, issued_epoch))
            or not 0 <= issued_epoch < start_epoch or time.time() >= start_epoch):
        raise ValueError("explicit future campaign required; never reinterpret past activity")
    receipt, public, key, records = inspected
    if set(records) != set(CASE_ORDER):raise ValueError("exact ordered 39-case inventory required")
    for identifier in CASE_ORDER:
        original, case, _ = records[identifier];split, number = identifier.split("-")
        mode, _, _, role, _ = materials.CASES[int(number)-1]
        actor = [t for t in original["tickets"] if t["principal_id"] == role+"_"+split]
        if (case["fixed_control_mode"] != mode or len(actor) != 1 or actor[0]["status"] != "approved"
                or actor[0]["scopes"] != materials.case_scopes(mode)):
            raise ValueError("reviewed original case scope required")
    end_epoch = start_epoch+3600
    previous = os.umask(0o077)
    try:
        output.mkdir(mode=0o700);registries = {}
        for ordinal, identifier in enumerate(CASE_ORDER):
            original, old_case, _ = records[identifier]
            if identifier.endswith("-13"):raw = registries[identifier[:2]+"-05"]
            else:
                payload = copy.deepcopy(original);payload.update(registry_id=uuid.uuid4().hex, issued_epoch=issued_epoch)
                for ticket in payload["tickets"]:
                    ticket.update(ticket_id=uuid.uuid4().hex, valid_from_epoch=start_epoch, valid_until_epoch=end_epoch)
                with tempfile.TemporaryDirectory(prefix="sign-", dir=output) as directory:
                    source = Path(directory)/"payload";source.write_bytes(authz.canonical_payload(payload));source.chmod(0o600)
                    signature = materials._command(openssl, ["pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(source)])
                raw = materials._json({"payload": payload, "signature_base64": base64.b64encode(signature).decode()})
                authz.verify_registry(raw, public, expected_issuer=receipt["issuer_id"],
                    expected_public_key_sha256=receipt["authorization_issuer_public_key_sha256"], openssl_executable=openssl)
            registries[identifier] = raw;materials._new_file(output, "registries/"+identifier+".json", raw)
            case = copy.deepcopy(old_case)
            case.update(scheduled_start_epoch=start_epoch, scheduled_end_epoch=end_epoch, materials_root=str(root),
                original_materials_manifest_sha256=manifest_pin, publication_kind="new_future_activity_only_not_historical_reinterpretation",
                publication_schedule_mode=MODE, campaign_case_order_index=ordinal)
            materials._new_file(output, "operator-cases/"+identifier+".json", materials._json(case))
        publication = {"schema_version": 1, "status": "new_future_registry_campaign_published_not_activated",
            "schedule_mode": MODE, "start_epoch": start_epoch, "end_epoch": end_epoch, "case_order": list(CASE_ORDER),
            "original_materials": str(root), "original_materials_manifest_sha256": manifest_pin,
            "issuer_id": receipt["issuer_id"], "authorization_issuer_public_key_sha256": receipt["authorization_issuer_public_key_sha256"],
            "registry_count": 39, "new_identities_or_keys": 0, "original_materials_modified": False,
            "historical_capture_inputs_or_changes": False, "no_concurrent_case_observations": True,
            "approved_native_twins": "identical_new_registry_bytes_both_abstain", "activation_or_traffic_performed": False,
            "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        if time.time() >= start_epoch:raise ValueError("publication missed future start; retain unused and publish a new directory")
        materials._new_file(output, "public-receipt.json", materials._json(publication))
        files = {p.relative_to(output).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.rglob("*")) if p.is_file()}
        materials._new_file(output, "publication-manifest.json", materials._json({"schema_version": 1, "files_sha256": files}))
        return {"status": publication["status"], "output": str(output), "registries": 39, "new_identities_or_keys": 0}
    finally:os.umask(previous)


def publish_campaign(root, output, start_epoch, *, expected_materials_manifest_sha256, openssl_executable=None):
    if os.name != "posix" or os.geteuid() != 0 or not Path("/opt/unetlab").is_dir():
        raise ValueError("campaign publication is restricted to root on the existing EVE operator host")
    output = Path(output);now = time.time()
    if output.parent != schedule.ROOT or re.fullmatch(r"lab02-cohort-campaign-\d{8}T\d{6}Z", output.name) is None:
        raise ValueError("new timestamped /root campaign directory required")
    if type(start_epoch) not in (int, float) or not math.isfinite(start_epoch) or not now < start_epoch <= now+86400:
        raise ValueError("explicit future start within 24 hours required")
    openssl = authz._openssl(openssl_executable)
    inspected = schedule.inspect_materials(root, expected_materials_manifest_sha256, openssl)
    return _publish_checked(root, output, expected_materials_manifest_sha256, start_epoch=start_epoch,
                            issued_epoch=time.time(), openssl=openssl, inspected=inspected)


def main():
    parser = argparse.ArgumentParser(description=__doc__);parser.add_argument("--apply", action="store_true")
    parser.add_argument("--materials", type=Path);parser.add_argument("--materials-manifest-sha256")
    parser.add_argument("--output", type=Path);parser.add_argument("--start-epoch", type=float);args = parser.parse_args()
    result = plan() if not args.apply else publish_campaign(args.materials,
        args.output or Path("/root")/("lab02-cohort-campaign-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")),
        args.start_epoch, expected_materials_manifest_sha256=args.materials_manifest_sha256)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":main()
