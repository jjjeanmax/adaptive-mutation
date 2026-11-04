#!/usr/bin/python3
"""After review only: sign separate native leaves on the EVE operator host.

Never creates a CA, never deploys, never contacts a guest, never prints secrets.
Do NOT run this preparer from Windows or a service guest.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path

from contract import ASSETS

PINNED_CA_PEM_SHA256 = "290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca"
EXISTING_CA = Path("/root/lab02-corporate-private-20261104T142610Z/operator-only")


def validity_utc(certificate):
    # EVE's existing cryptography41 predates the timezone-aware convenience
    # properties. Certificate ASN.1 validity is UTC in both API generations.
    if hasattr(certificate, "not_valid_before_utc"):
        return certificate.not_valid_before_utc, certificate.not_valid_after_utc
    return (certificate.not_valid_before.replace(tzinfo=timezone.utc),
            certificate.not_valid_after.replace(tzinfo=timezone.utc))


def operator_destination(output: Path) -> None:
    if os.name != "posix" or os.geteuid() != 0 or not Path("/opt/unetlab").is_dir():
        raise ValueError("only the Linux EVE operator host may sign native credentials")
    if (not output.is_absolute() or output.parent != Path("/root") or output.exists() or output.is_symlink()
            or not output.name.startswith("lab02-native-private-")):
        raise ValueError("output must be a NEW /root/lab02-native-private-* directory outside Git")
    for path in (Path("/root"), EXISTING_CA, EXISTING_CA / "ca.key", EXISTING_CA / "ca.crt"):
        info = path.lstat()
        if path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("existing operator private bundle ownership/permissions are unsafe")
    if (EXISTING_CA / "ca.key").stat().st_mode & 0o077:
        raise ValueError("the existing CA private key must be root-only")


def prepare(output: Path, uid: int, python_executable: str) -> dict:
    operator_destination(output)
    if isinstance(uid, bool) or not 100 <= uid <= 65533:
        raise ValueError("explicit reviewed dedicated UID required")
    if python_executable not in {"/usr/bin/python3.12", "/usr/bin/python3.13", "/usr/bin/python3.14"}:
        raise ValueError("review the actual guest system Python realpath before preparation")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    ca_pem = (EXISTING_CA / "ca.crt").read_bytes()
    if hashlib.sha256(ca_pem).hexdigest() != PINNED_CA_PEM_SHA256:
        raise ValueError("existing public CA does not match the enrolled operator CA pin")
    ca = x509.load_pem_x509_certificate(ca_pem)
    ca_key = serialization.load_pem_private_key((EXISTING_CA / "ca.key").read_bytes(), password=None)
    if ca_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError("existing CA key and certificate disagree")
    now = datetime.now(timezone.utc)
    valid_before, valid_after = validity_utc(ca)
    if not valid_before <= now < valid_after:
        raise ValueError("existing CA is not currently valid")
    output.mkdir(mode=0o700)

    def write(name: str, content: bytes) -> None:
        path = output / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)

    def leaf(name: str, server_ip: str | None) -> tuple[bytes, bytes, str]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                   .issuer_name(ca.subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(min(now + timedelta(days=14), valid_after))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server_ip else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True))
        if server_ip:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.IPAddress(ipaddress.ip_address(server_ip))]), critical=False)
        certificate = builder.sign(ca_key, hashes.SHA256())
        der = certificate.public_bytes(serialization.Encoding.DER)
        return (certificate.public_bytes(serialization.Encoding.PEM),
                key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                hashlib.sha256(der).hexdigest())

    fingerprints = {}
    for index in (1, 2, 3):
        certificate, key, fingerprint = leaf(f"lab02-native-client-{index}", None)
        write(f"client-{index}/client.crt", certificate)
        write(f"client-{index}/client.key", key)
        write(f"client-{index}/ca.crt", ca_pem)
        fingerprints[index] = fingerprint
    fixture = b"Lab02 bounded non-production research fixture.\n"
    fixture_sha = hashlib.sha256(fixture).hexdigest()
    for asset, address in ASSETS.items():
        prefix = asset.lower()
        certificate, key, _ = leaf(prefix + "-native.lab02", address)
        for name, content in {"server.crt": certificate, "server.key": key, "ca.crt": ca_pem}.items():
            write(f"{prefix}/etc/lab02-native/{name}", content)
        if asset == "DMZ":
            # Native DMZ client-3 is entirely distinct from the Web proxy key.
            write(f"{prefix}/etc/lab02-native/remote-client.crt", (output / "client-3/client.crt").read_bytes())
            write(f"{prefix}/etc/lab02-native/remote-client.key", (output / "client-3/client.key").read_bytes())
            peers = [{"ip": "198.18.0.10", "certificate_sha256": fingerprints[1]},
                     {"ip": "10.10.20.10", "certificate_sha256": fingerprints[2]}]
        else:
            peers = [{"ip": ASSETS["DMZ"], "certificate_sha256": fingerprints[3]}]
        config = {"schema_version": 1, "asset_id": asset, "uid": uid,
                  "python_executable": python_executable, "fixture_sha256": fixture_sha,
                  "allowed_peers": peers, "server_cert": "/etc/lab02-native/server.crt",
                  "server_key": "/etc/lab02-native/server.key", "ca_cert": "/etc/lab02-native/ca.crt",
                  "remote_client_cert": "/etc/lab02-native/remote-client.crt" if asset == "DMZ" else None,
                  "remote_client_key": "/etc/lab02-native/remote-client.key" if asset == "DMZ" else None}
        write(f"{prefix}/etc/lab02-native/config.json", (json.dumps(config, sort_keys=True, indent=2) + "\n").encode())
        write(f"{prefix}/srv/lab02-native/fixture.bin", fixture)
        # Selected-role staging contains only that role's leaf/config/fixture
        # and the reviewed runtime source. CA key/operator/other-role keys are
        # never in a guest install tree. The installer needs an explicitly
        # operator-reviewed SHA of this exact per-role manifest.
        for name in ("contract.py", "service.py", "evidence.py", "collector.py"):
            write(f"{prefix}/opt/lab02/native-state-sensor/{name}", Path(__file__).with_name(name).read_bytes())
        write(f"{prefix}/etc/systemd/system/lab02-data-agent.service", Path(__file__).with_name("lab02-data-agent.service").read_bytes())
        files = {path.relative_to(output / prefix).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted((output / prefix).rglob("*")) if path.is_file()}
        manifest = {"schema_version": 1, "asset_id": asset, "uid": uid, "gid": uid, "files": files}
        write(f"{prefix}/install-manifest.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
    # CA private key is deliberately never an output artifact.
    receipt = {"schema_version": 1, "status": "prepared_not_deployed", "existing_ca_pem_sha256": PINNED_CA_PEM_SHA256,
               "private_ca_copied": False, "distinct_client_certificate_sha256": fingerprints,
               "fixture_sha256": fixture_sha, "output": str(output),
               "install_manifest_sha256": {asset: hashlib.sha256((output / asset.lower() / "install-manifest.json").read_bytes()).hexdigest()
                                           for asset in ASSETS}}
    write("public-receipt.json", (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode())
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--python-executable", required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.output, args.uid, args.python_executable), sort_keys=True))


if __name__ == "__main__":
    main()
