"""Read-only guest-side prerequisites for observing existing native V3 sources.

Run on DMZ or INTERNAL via the enrolled management route. A positive result
covers these local checks only. Peer enrollment and paired collection still
require end-to-end verification.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


ROOT = Path("/etc/lab02-native-context-v3")
SOURCE = Path("/opt/lab02/native-state-sensor-v3")
BOOT = Path("/proc/sys/kernel/random/boot_id")
UNIT = "lab02-data-agent-v3.service"
ASSETS = {"DMZ": "10.10.10.10", "INTERNAL": "10.10.30.10"}


def command(*args):
    return subprocess.run(args, capture_output=True, timeout=5, text=True)


def digest(path):
    path = Path(path)
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size > 1048576:
        raise ValueError(f"unreadable public input: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect():
    boot = BOOT.read_text().strip()
    enrollment = json.loads((ROOT / "enrollment.json").read_text())
    asset = enrollment["asset_id"]
    address = ASSETS[asset]
    required = {name: SOURCE / name for name in ("producer_v3.py", "contract_v3.py", "native_service_v3.py")}
    required["authz_context.py"] = Path("/opt/lab02/authz_context.py")
    pins = {name: digest(path) == enrollment["source_sha256"][name] for name, path in required.items()}
    pins.update(unit=digest(Path("/etc/systemd/system") / UNIT) == enrollment["unit_sha256"],
                issuer=digest(ROOT / "issuer.pub") == enrollment["public_key_sha256"],
                transport=digest(ROOT / "native-transport.json") == enrollment["transport_sha256"])
    cert = "/etc/lab02-native/server.crt"
    ca = "/etc/lab02-native/ca.crt"
    chain = command("openssl", "verify", "-purpose", "sslserver", "-verify_ip", address,
                    "-CAfile", ca, cert)
    dates = command("openssl", "x509", "-noout", "-dates", "-in", cert)
    dates.check_returncode()
    ca_dates = command("openssl", "x509", "-noout", "-dates", "-in", ca)
    ca_dates.check_returncode()
    services = {}
    for service in (UNIT, "lab02-guest-boundary-verify.service", "auditd.service"):
        state = command("systemctl", "show", "-p", "ActiveState", "--value", service)
        state.check_returncode()
        services[service] = state.stdout.strip()
    sockets = command("ss", "-lntH", "sport = :9443")
    sockets.check_returncode()
    endpoints = [line.split()[3] for line in sockets.stdout.splitlines()]
    rules = command("auditctl", "-l")
    rules.check_returncode()
    # This is just an inventory. Scope, syscall coverage and first-match
    # semantics still need the prospective collector's audit check.
    matching_rules = [line for line in rules.stdout.splitlines()
                      if {"lab02_native_v3_uid", "key=lab02_native_v3_uid"} & set(line.split())]
    stable = BOOT.read_text().strip() == boot
    conditions = {"boot_stable": stable, "boot_enrolled": enrollment["source_boot_id"] == boot,
                  "code_and_public_files_match_enrollment": all(pins.values()),
                  "server_certificate_chain_time_and_ip_valid": chain.returncode == 0,
                  "services_active": all(v == "active" for v in services.values()),
                  "existing_listener_at_expected_address": f"{address}:9443" in endpoints,
                  "native_v3_audit_key_present": bool(matching_rules)}
    return {"schema": "native_source_local_preflight/1", "unix_ns": time.time_ns(),
            "asset": asset, "boot_id": boot, "enrolled_boot_id": enrollment["source_boot_id"],
            "enrollment_sha256": digest(ROOT / "enrollment.json"), "public_file_pins": pins,
            "server_cert_dates": dates.stdout.splitlines(), "ca_dates": ca_dates.stdout.splitlines(),
            "ca_pem_sha256": digest(ca), "tls_verify_rc": chain.returncode,
            "tls_verify_errors": [ln for ln in chain.stderr.splitlines() if ln.startswith("error ")][:8],
            "native_v3_audit_key_rule_count": len(matching_rules), "services": services,
            "conditions": conditions, "local_checks_passed": all(conditions.values())}


if __name__ == "__main__":
    if os.name != "posix":
        raise SystemExit("Run on a registered Linux guest")
    report = inspect()
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if report["local_checks_passed"] else 2)
