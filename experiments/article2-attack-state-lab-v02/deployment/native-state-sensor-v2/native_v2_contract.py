"""Fixed native-v2 observation contracts. Unique module, no activity on import."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import ssl
import stat
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
BASE_SOURCE = HERE.parent / "native-state-sensor"
BASE_RUNTIME = Path("/opt/lab02/native-state-sensor")
V2_RUNTIME = PurePosixPath("/opt/lab02/native-state-sensor-v2")
UNIT = "lab02-data-agent-v2.service"
IDENTIFIER = "lab02-native-authz-v2"
PRODUCER = "lab02-native-authorization-context-v2"
CONTEXT_ROOT = PurePosixPath("/etc/lab02-native-context-v2")
CONFIG = CONTEXT_ROOT / "enrollment.json"
TRANSPORT = CONTEXT_ROOT / "native-transport.json"
REGISTRY = CONTEXT_ROOT / "signed-registry.json"
PUBLIC_KEY = CONTEXT_ROOT / "issuer.pub"
MAX_RECORD = 16384
ASSETS = {"DMZ": "10.10.10.10", "INTERNAL": "10.10.30.10"}
SHA = re.compile(r"[a-f0-9]{64}\Z")
SOURCE_PINS = {
    "contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653",
    "service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef",
    "evidence.py": "26da94e18e8cc6e041dc42b91836800fbf5bb81e1444620958b4298a62550a68"}
ACTION_MAP = {"authentication": "open_session", "execution_context": "open_session", "session_open": "open_session",
              "discovery_action": "inventory", "remote_connection": "remote_inventory",
              "fixture_read": "read_fixture", "response_queued": "read_fixture"}
CANONICAL_ACTION_MAP = {"execution_context": "open_session", "discovery_action": "inventory",
                        "remote_connection": "remote_inventory", "remote_authentication": "open_session",
                        "remote_session_open": "open_session", "collection_action": "read_fixture"}


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:raise ValueError("duplicate native-v2 JSON member")
            result[key] = value
        return result
    def invalid(value):raise ValueError("nonfinite native-v2 JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def secure_file(path: Path, limit=65536) -> tuple[bytes, dict]:
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("root context source path must be canonical and absolute")
    for item in (path, *path.parents):
        info = item.lstat()
        if item.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("root context custody requires protected root-owned ancestors")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
        raise ValueError("root context source file exceeds type/link/size contract")
    raw = path.read_bytes()
    return raw, {"path": str(path), "uid": info.st_uid, "gid": info.st_gid,
                 "mode": stat.S_IMODE(info.st_mode), "device": info.st_dev, "inode": info.st_ino,
                 "bytes": len(raw), "sha256": sha(raw)}


def load_base(name: str, *, runtime=False):
    """Only fixed reviewed source, never a path/module supplied in a capture."""
    if name not in SOURCE_PINS:raise ValueError("unreviewed native base module")
    directory = BASE_RUNTIME if runtime else BASE_SOURCE
    for dependency in {name, "contract.py"}:
        path = directory / dependency
        raw = secure_file(path, 131072)[0] if runtime else path.read_bytes()
        if sha(raw.replace(b"\r\n", b"\n")) != SOURCE_PINS[dependency]:
            raise ValueError("reviewed native base source pin mismatch")
    if str(directory) not in sys.path:sys.path.insert(0, str(directory))
    loaded_contract = sys.modules.get("contract")
    if loaded_contract is not None and sha(Path(loaded_contract.__file__).read_bytes().replace(b"\r\n", b"\n")) != SOURCE_PINS["contract.py"]:
        raise ValueError("native base contract import was shadowed")
    spec = importlib.util.spec_from_file_location("native_v2_base_" + name.replace(".", "_"), directory / name)
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True; spec.loader.exec_module(module)
    finally:sys.dont_write_bytecode = before
    if name == "evidence.py":
        # Actual v2 trusted Journal unit and actual v2 audited worker argv path.
        # Raw trusted metadata/occurrence times are NEVER renamed or retimed.
        module.UNIT = UNIT; module.CODE = V2_RUNTIME
    return module


def validate_enrollment(value: dict) -> dict:
    expected = {"schema_version", "asset_id", "issuer_id", "public_key_sha256", "registry_path", "public_key_path", "outgoing_credentials"}
    if (not isinstance(value, dict) or set(value) != expected or value["schema_version"] != 2
            or value["asset_id"] not in ASSETS or not isinstance(value["issuer_id"], str) or not 1 <= len(value["issuer_id"]) <= 128
            or not SHA.fullmatch(value["public_key_sha256"]) or value["registry_path"] != str(REGISTRY)
            or value["public_key_path"] != str(PUBLIC_KEY)):
        raise ValueError("invalid fixed native-v2 context enrollment")
    mappings = value["outgoing_credentials"]
    if not isinstance(mappings, list) or len(mappings) > 3 or (value["asset_id"] == "INTERNAL" and mappings):
        raise ValueError("native-v2 outgoing identities are bounded to the DMZ service")
    peers = set()
    for entry in mappings:
        if (not isinstance(entry, dict) or set(entry) != {"peer_certificate_sha256", "certificate_sha256", "certificate_path", "private_key_path"}
                or not SHA.fullmatch(entry["peer_certificate_sha256"]) or not SHA.fullmatch(entry["certificate_sha256"])
                or entry["peer_certificate_sha256"] in peers):raise ValueError("invalid outgoing native credential mapping")
        peers.add(entry["peer_certificate_sha256"])
        for field, suffix in (("certificate_path", ".crt"), ("private_key_path", ".key")):
            path = PurePosixPath(entry[field])
            if path.parent != CONTEXT_ROOT / "tls" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}" + re.escape(suffix), path.name):
                raise ValueError("outgoing native credential path outside the fixed own-role directory")
    return value


def public_enrollment(value: dict) -> dict:
    return {key: value[key] for key in ("schema_version", "asset_id", "issuer_id", "public_key_sha256")} | {
        "outgoing_certificate_mapping": [{key: row[key] for key in ("peer_certificate_sha256", "certificate_sha256")}
                                         for row in value["outgoing_credentials"]]}


def registry_reference(registry) -> dict:
    return {"issuer_id": registry.issuer_id, "registry_id": registry.registry_id,
            "registry_sha256": registry.registry_sha256, "public_key_sha256": registry.public_key_sha256,
            "signature_sha256": registry.signature_sha256}


def auth_key(native: dict, fingerprint: str) -> str:
    return "actual-mtls-" + sha(canonical({key: native[key] for key in
        ("boot_id", "pid", "start_ticks", "process_ref", "session_id")} | {"peer_certificate_sha256": fingerprint}))


def action(native: dict, asset: str) -> tuple[str, str]:
    # Authorization applies to where the action executes. A DMZ connection's
    # native target stays INTERNAL, but its operation asset is DMZ.
    return asset, ACTION_MAP[native["operation"]]


def outgoing_public_pin(entry: dict) -> str:
    raw, _ = secure_file(Path(entry["certificate_path"]), 16384)
    fingerprint = sha(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))
    if fingerprint != entry["certificate_sha256"]:raise ValueError("own outgoing native certificate pin changed")
    key = Path(entry["private_key_path"])
    secure_file(key, 16384)  # custody only; no export/hash artifact for the key
    if key.stat().st_mode & 0o007:raise ValueError("own-role native private key is readable outside its service group")
    return fingerprint
