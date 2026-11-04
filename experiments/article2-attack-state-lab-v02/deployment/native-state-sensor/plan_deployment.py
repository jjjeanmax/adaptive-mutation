#!/usr/bin/python3
"""Print a reviewable native deployment plan; deliberately has NO apply mode."""
from __future__ import annotations

import argparse
import json

from contract import ASSETS, CODE, CONFIG, FIXTURE, PORT, UNIT
from evidence import AUDIT_KEY


def plan(asset: str, uid: int) -> dict:
    if asset not in ASSETS or isinstance(uid, bool) or not 100 <= uid <= 65533:
        raise ValueError("known asset and a reviewed dedicated nonroot UID required")
    inbound = ["198.18.0.10", "10.10.20.10"] if asset == "DMZ" else [ASSETS["DMZ"]]
    outbound = [{"source": ASSETS["DMZ"], "destination": ASSETS["INTERNAL"], "tcp_destination_port": PORT}] if asset == "DMZ" else []
    rule = (f"-a always,exit -F arch=b64 -S execve,execveat,uname,openat,read,connect,bind,accept,accept4 "
            f"-F uid={uid} -k {AUDIT_KEY}")
    return {"schema_version": 1, "status": "REVIEW_ONLY_NO_LIVE_APPLY", "asset_id": asset,
            "prerequisites": ["Verify x86_64, auditd active/no loss, immutable audit configuration status, clock calibration source.",
                              "Check UID/name unused or already dedicated exclusively to this owned unit.",
                              "Review independent EDGE and guest 9443 policy migration plus new persistence hash enrollment.",
                              "Sign distinct native leaves only on the EVE operator host using the existing pinned CA.",
                              "Never copy the CA private key, operator SSH key, MGMT credentials, or existing Web proxy key."],
            "account": {"name": "lab02data", "uid": uid, "system": True,
                        "shell": "/usr/sbin/nologin", "password_locked": True, "home": "/nonexistent"},
            "directories": [{"path": str(CODE), "owner": "root:root", "mode": "0755"},
                            {"path": "/etc/lab02-native", "owner": "root:lab02data", "mode": "0750"},
                            {"path": "/srv/lab02-native", "owner": "root:root", "mode": "0755"}],
            "files": [{"source": name, "destination": str(CODE / name), "owner": "root:root", "mode": "0644"}
                      for name in ("contract.py", "service.py", "evidence.py", "collector.py")]
                     + [{"destination": str(CONFIG), "owner": "root:lab02data", "mode": "0640"},
                        {"destination": str(FIXTURE), "owner": "root:root", "mode": "0444", "maximum_bytes": 4096},
                        {"destination": f"/etc/systemd/system/{UNIT}", "source": UNIT, "owner": "root:root", "mode": "0644"}],
            "credentials": {"public_ca": "/etc/lab02-native/ca.crt", "server_certificate": "/etc/lab02-native/server.crt",
                            "server_private_key": {"path": "/etc/lab02-native/server.key", "owner": "root:lab02data", "mode": "0640"},
                            "distinct_remote_client_key": "/etc/lab02-native/remote-client.key" if asset == "DMZ" else None},
            "network_proposal": {"listener": [ASSETS[asset], PORT], "allowed_inbound_source_ips": inbound,
                                 "outbound": outbound, "guest_forwarding": 0,
                                 "return_packets": "exact reverse tuple with established state only",
                                 "management": "existing SOC-to-guest-MGMT:22 only; never use MGMT for command sessions"},
            "audit": {"owned_file": "/etc/audit/rules.d/73-lab02-native.rules", "append_only_owned_rules": [rule],
                      "before_apply": ["auditctl -s", "auditctl -l", "compare dedicated UID and existing rules; abort on locked audit or ownership conflict"],
                      "apply_after_review_only": f"auditctl {rule}",
                      "after_apply": ["auditctl -l", "auditctl -s", "retain initial/final lost/backlog counters"],
                      "forbidden": ["-D", "flush", "audit mode changes", "augenrules --load of unreviewed unrelated rules"],
                      "rollback_after_review_only": f"auditctl {rule.replace('-a always,exit', '-d always,exit', 1)}"},
            "activation_after_review_only": ["systemd-analyze verify /etc/systemd/system/lab02-data-agent.service",
                                             "verify exact root-owned source/config/certificate hashes and file permissions",
                                             "systemctl daemon-reload", "systemctl start lab02-data-agent.service",
                                             "independent socket/PID/UID/unit/audit/clock and forbidden path checks",
                                             "enable only after the reviewed persistence profile and packet checks pass"],
            "classifier": "Separate proposed native enrollment; no model fitting/threshold change; q5 not supported by these facts.",
            "limits": ["Controlled initial foothold is explicitly granted, not an exploit.",
                       "A command session is not proof of malicious intent or production transferability.",
                       "No transfer completion is inferred from sendall/HTTP200/TLS return."]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--asset", choices=tuple(ASSETS), required=True)
    parser.add_argument("--uid", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(plan(args.asset, args.uid), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
