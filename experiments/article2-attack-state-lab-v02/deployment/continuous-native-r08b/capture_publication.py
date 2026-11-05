"""Fixed read-only public native publication snapshot; no keys or installation.

Operator custody/actual acquisition clocks are recorded by the SSH collector,
not fabricated by this source. This source only returns the four original
root-protected public configuration bodies and actual before/after metadata.
"""
from __future__ import annotations
import base64
import os
from pathlib import Path
import sys

RUNTIME = Path("/opt/lab02/native-state-sensor-v2")
if str(RUNTIME) not in sys.path:sys.path.insert(0, str(RUNTIME))
import native_v2_contract as contract

PATHS = {"native-transport.json": contract.TRANSPORT, "signed-registry.json": contract.REGISTRY,
         "issuer.pub": contract.PUBLIC_KEY, "context-enrollment.json": contract.CONFIG}


def snapshot():
    if os.geteuid() != 0:raise ValueError("existing source root custody required")
    originals, before = {}, {}
    for name, path in PATHS.items():
        raw, metadata = contract.secure_file(Path(path), 131072)
        originals[name] = raw;before[name] = metadata
    enrollment = contract.validate_enrollment(contract.strict_json(originals["context-enrollment.json"]))
    native = contract.load_base("contract.py", runtime=True).validate_config(contract.strict_json(originals["native-transport.json"]))
    if native["asset_id"] != enrollment["asset_id"] or native["uid"] != 62020:raise ValueError("actual role/native UID mismatch")
    import authz_context
    authz_context.verify_registry(originals["signed-registry.json"], originals["issuer.pub"],
        expected_issuer=enrollment["issuer_id"], expected_public_key_sha256=enrollment["public_key_sha256"])
    after = {}
    for name, path in PATHS.items():
        raw, metadata = contract.secure_file(Path(path), 131072)
        if raw != originals[name]:raise ValueError("public native publication changed during acquisition")
        after[name] = metadata
    if after != before:raise ValueError("public native publication metadata changed during acquisition")
    manifest = {"schema_version": 1, "kind": "root_native_publication_snapshot_r08b", "asset_id": native["asset_id"],
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "kernel_clock_ticks": os.sysconf("SC_CLK_TCK"),
        "files_sha256": {name: contract.sha(raw) for name, raw in originals.items()},
        "protected_custody_before": before, "protected_custody_after": after}
    files = {**originals, "publication.json": contract.canonical(manifest)+b"\n"}
    return {name: base64.b64encode(raw).decode("ascii") for name, raw in files.items()}


def snapshot_api(*, issuer_id, public_key_sha256):
    """Independent fixed INTERNAL API public registry; operator pins issuer."""
    if os.geteuid() != 0:raise ValueError("existing source root custody required")
    paths = {"registry.json":Path("/etc/lab02-api-v2/registry.json"),
             "issuer.pub":Path("/etc/lab02-api-v2/issuer.pub")}
    originals, before, after = {}, {}, {}
    for name,path in paths.items():
        originals[name],before[name]=contract.secure_file(path,131072)
    import authz_context
    authz_context.verify_registry(originals["registry.json"],originals["issuer.pub"],
        expected_issuer=issuer_id,expected_public_key_sha256=public_key_sha256)
    for name,path in paths.items():
        raw,after[name]=contract.secure_file(path,131072)
        if raw!=originals[name]:raise ValueError("API public publication changed during acquisition")
    if before!=after:raise ValueError("API public publication custody changed during acquisition")
    header={"schema_version":1,"kind":"root_api_publication_snapshot_r08b","asset_id":"DMZ.API",
        "boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "files_sha256":{name:contract.sha(raw)for name,raw in originals.items()},
        "protected_custody_before":before,"protected_custody_after":after}
    return {name:base64.b64encode(raw).decode("ascii")for name,raw in
            {**originals,"publication.json":contract.canonical(header)+b"\n"}.items()}


if __name__ == "__main__":
    # No secret key body or private source-key fingerprint is read or exported.
    print(contract.canonical(snapshot()).decode("ascii"), flush=True)
