"""Verify an offline public candidate for the two-host benign native telemetry channel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile


LAB = Path(__file__).resolve().parents[2]
SOURCE = LAB / "deployment/native-state-sensor-v3"
sys.path.insert(0, str(SOURCE))
import contract_v3 as contract
import producer_v3 as producer


INVENTORY = LAB / "validation/native-epoch-public-inventory-20261212.json"
INVENTORY_HASH = "287e9cc0a259a5ea5fb0d800092c81cd2d981551394576e327ec5b1c075d12d0"
EXPIRED_CA = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
CERTS = ("ca.crt", "DMZ-server.crt", "INTERNAL-server.crt", "QA-client.crt", "DMZ-client.crt")
ROLES = ("DMZ", "INTERNAL")
EXTRA = ("issuer.pub", "signed-registry.json")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_public(root):
    names = set(CERTS + EXTRA)
    names.update(f"{role}-{kind}.json" for role in ROLES for kind in ("enrollment", "transport"))
    require(root.is_dir() and not root.is_symlink() and root.resolve() == root.absolute(),
            "candidate must be a canonical directory")
    require({p.name for p in root.iterdir()} == names, "expected exactly eleven public candidate files")
    result = {}
    for name in sorted(names):
        path = root / name
        meta = path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and 0 < meta.st_size <= 65536,
                f"expected bounded regular public file {name}")
        raw = path.read_bytes()
        require(b"PRIVATE KEY" not in raw and len(raw) == meta.st_size, f"invalid public file {name}")
        result[name] = raw
    return result


def inspect(root, approved_ca, start, end):
    require(type(start) is int and type(end) is int and 0 < start < end, "integral UTC interval required")
    require(re.fullmatch(r"[a-f0-9]{64}", approved_ca) and approved_ca != EXPIRED_CA,
            "independently approved successor CA pin required")
    inventory = INVENTORY.read_bytes()
    require(digest(inventory) == INVENTORY_HASH, "historical public inventory changed")
    old = {item["asset"]: item for item in json.loads(inventory)["sources"]}
    data = read_public(root)
    require(digest(data["ca.crt"]) == approved_ca, "candidate differs from approved successor CA pin")
    leaf = {}
    for name in CERTS:
        raw = data[name]
        require(raw.count(b"-----BEGIN CERTIFICATE-----") == 1 and
                raw.strip().startswith(b"-----BEGIN CERTIFICATE-----") and
                raw.strip().endswith(b"-----END CERTIFICATE-----"), f"single public certificate required: {name}")
        leaf[name] = digest(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))
    require(len(set(leaf.values())) == len(leaf), "certificate reused between roles")
    exe = shutil.which("openssl")
    if not exe and os.name == "nt":
        exe = r"C:\Program Files\Git\usr\bin\openssl.exe"
    require(exe and Path(exe).is_file(), "OpenSSL required")
    with tempfile.TemporaryDirectory() as temp:
        public = Path(temp)
        for name in CERTS:
            (public / name).write_bytes(data[name])
        def x509(name, *args):
            cmd = [exe, "x509", "-in", str(public / name), "-noout", *args]
            return subprocess.run(cmd, capture_output=True, check=True, timeout=5).stdout.decode("ascii")
        require("CA:TRUE" in x509("ca.crt","-ext","basicConstraints"), "expected certificate authority")
        public_keys = []
        for name in CERTS:
            public_keys.append(x509(name,"-pubkey"))
            if name == "ca.crt":
                continue
            expected_usage = "TLS Web Server Authentication" if name.endswith("-server.crt") else "TLS Web Client Authentication"
            usage = x509(name,"-ext","extendedKeyUsage").splitlines()
            require(len(usage) == 2 and usage[1].strip() == expected_usage and
                    "CA:FALSE" in x509(name,"-ext","basicConstraints"), f"unexpected role/usage for {name}")
        require(len(set(public_keys)) == len(public_keys), "key reused between TLS roles")
        def verify(name, when, *args):
            cmd = [exe, "verify", "-no-CApath", "-no-CAstore", "-CAfile", str(public / "ca.crt"),
                   "-attime", str(when), *args, str(public / name)]
            check = subprocess.run(cmd, capture_output=True, timeout=5)
            require(check.returncode == 0, f"invalid {name} at {when}: {args}")
        for when in (start, end):
            verify("ca.crt", when, "-check_ss_sig")
            for role in ROLES:
                verify(f"{role}-server.crt", when, "-purpose", "sslserver", "-verify_ip", contract.ASSETS[role])
                verify(f"{role}-server.crt", when, "-purpose", "sslserver", "-verify_hostname", role.lower()+"-native.lab02")
            for name in ("QA-client.crt", "DMZ-client.crt"):
                verify(name, when, "-purpose", "sslclient")
    authz = producer.authz_module()
    issuer = old["DMZ"]["authority_id"]
    expected_issuer = old["DMZ"]["registry_public_key_sha256"]
    registry = authz.verify_registry(data["signed-registry.json"], data["issuer.pub"],
        expected_issuer=issuer, expected_public_key_sha256=expected_issuer, openssl_executable=exe)
    require(registry.registry_id != old["DMZ"]["registry_id"], "fresh signed registry required")
    producer_ids = []
    for role, client in (("DMZ", "QA-client.crt"), ("INTERNAL", "DMZ-client.crt")):
        old_row = old[role]
        enrollment = producer.validate_enrollment(contract.strict_json(data[f"{role}-enrollment.json"]))
        transport = contract.validate_config(contract.strict_json(data[f"{role}-transport.json"]))
        require(enrollment["asset_id"] == transport["asset_id"] == role and
                enrollment["source_boot_id"] == old_row["boot_id"], f"{role} identity/boot mismatch")
        require(enrollment["issuer_id"] == issuer and enrollment["public_key_sha256"] == expected_issuer,
                f"{role} signing issuer mismatch")
        require(enrollment["transport_sha256"] == digest(data[f"{role}-transport.json"]) and
                transport["fixture_sha256"] == old_row["fixture_digest"] and transport["uid"] == old_row["service_uid"] and
                transport["python_executable"] == old_row["actual_python"], f"{role} runtime binding mismatch")
        producer_ids.append(enrollment["producer_id"])
        peer = leaf[client]
        ip = "10.10.20.10" if role == "DMZ" else contract.ASSETS["DMZ"]
        require(transport["allowed_peers"] == [{"ip":ip,"certificate_sha256":peer}],
                f"{role} expected exactly its own QA path")
        expected = [] if role == "INTERNAL" else [{"peer_certificate_sha256":peer,
            "certificate_sha256":leaf["DMZ-client.crt"],
            "certificate_path":str(contract.CONTEXT_ROOT/"tls/active.crt"),
            "private_key_path":str(contract.CONTEXT_ROOT/"tls/active.key")}]
        require(enrollment["outgoing_credentials"] == expected, f"{role} outgoing leaf/peer binding mismatch")
        # A single ticket must cover the entire proposed interval per operation.
        ops = ("open_session", "remote_inventory") if role == "DMZ" else (
            "open_session", "inventory", "read_fixture")
        for op in ops:
            tickets = []
            for when in (start, end):
                assessment = authz.assess_context(registry, peer_certificate_sha256=peer, asset_id=role,
                                                  operation=op, server_epoch=when).to_dict()
                require(assessment["status"] == "known" and all(assessment["source_context"][key] for key in
                    ("identity_verified","allowlisted","approved_ticket_active","scope_match","window_valid")),
                    f"{role} signed scope/time mismatch for {op}")
                tickets.append(assessment["ticket_id"])
            require(tickets[0] == tickets[1], f"{role} ticket continuity unverified for {op}")
    require(len(set(producer_ids)) == 2 and not set(producer_ids) &
            {row["previous_producer_id"] for row in old.values()}, "fresh distinct source epochs required")
    return {"status":"offline_public_candidate_verified", "historical_inventory_sha256":INVENTORY_HASH,
            "authority_id":issuer, "validity_window_epoch":[start,end], "public_files_sha256":
            {name:digest(raw) for name,raw in data.items()}, "live_qualification_performed":False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_directory",type=Path)
    parser.add_argument("--approved-ca-sha256",required=True)
    parser.add_argument("--start",type=int,required=True)
    parser.add_argument("--end",type=int,required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(inspect(args.public_directory,args.approved_ca_sha256,args.start,args.end),indent=2))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"HOLD: {exc}\n")
