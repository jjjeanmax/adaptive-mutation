"""Operator-only approved initial apply; credentials stay in environment/Windows.

This fixed run creates only the UUID-owned table after the reviewed native
preflight and byte checks. It is not used by the estimator or attack agents.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex

import paramiko

DIRECTORY = "/root/lab02-host-guard-review-20261104T152910Z"
HOST_PINS = r"F:\Recherche\EVE-NG\bootstrap\known_hosts"
GUEST_PINS = r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts"
OPERATOR_KEY = r"C:\Users\prizrak\.ssh\lab02-eve-management"
HASHES = {
    "render_host_guard.py": "8ab78b612247db05aa795c89be2070304623d42b94013aebabdaf899c9c123fd",
    "eve7_preflight.py": "ea7b98aac8db513c9276eb4cfc835dbca5dc6d786b4c5735f049aaa5dbcd4d9c",
    "eve7-reviewed-boot-20261104.json": "65beee876e1d566acee28019d9657e97559c33da63a27bec6c9391efcb6230aa",
    "inventory.json": "f14bd68c1abc834f11847103a0d3ffd810e95e7c608e703a7a63497d7d826b06",
    "guard-candidate-checked-eve7.nft": "e7dd2db83b340dbbedfdf14ebf951888a271a5f4aced0026b20eb54699e0bb88",
}


def client(pins):
    connection = paramiko.SSHClient()
    connection.load_host_keys(pins)
    connection.set_missing_host_key_policy(paramiko.RejectPolicy())
    return connection


def fingerprint(connection):
    return "SHA256:" + base64.b64encode(hashlib.sha256(connection.get_transport().get_remote_server_key().asbytes()).digest()).decode().rstrip("=")


def command(connection, argv):
    _, output, error = connection.exec_command(shlex.join(argv), timeout=45)
    stdout, stderr = output.read().decode(), error.read().decode()
    code = output.channel.recv_exit_status()
    value = {"argv": argv, "returncode": code, "stdout": stdout, "stderr": stderr}
    if code:
        raise RuntimeError(json.dumps(value))
    return value


def main():
    report = {"kind": "operator_host_boundary_diagnostics_not_model_input", "applied": False, "checks": []}
    connections = []
    try:
        host = client(HOST_PINS); connections.append(host)
        host.connect("192.168.125.10", username="root", password=os.environ["LAB02_EVE_ROOT_PASSWORD"],
                     look_for_keys=False, allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        report["eve_host_key"] = fingerprint(host)
        with host.open_sftp() as sftp:
            for name, expected in HASHES.items():
                with sftp.open(DIRECTORY + "/" + name, "rb") as stream:
                    actual = hashlib.sha256(stream.read()).hexdigest()
                if actual != expected:
                    raise ValueError("Reviewed stage bytes changed: " + name)
        report["stage_sha256"] = HASHES
        preflight = ["python3", DIRECTORY + "/eve7_preflight.py", DIRECTORY + "/inventory.json",
                     DIRECTORY + "/eve7-reviewed-boot-20261104.json", "--expected-nodes", "1,2,3,4,5"]
        report["checks"].append(command(host, preflight))
        report["checks"].append(command(host, ["nft", "--check", "--file", DIRECTORY + "/guard-candidate-checked-eve7.nft"]))
        report["checks"].append(command(host, ["nft", "--file", DIRECTORY + "/guard-candidate-checked-eve7.nft"]))
        report["applied"] = True
        report["checks"].append(command(host, preflight + ["--expect-guard", "present"]))
        fresh = client(HOST_PINS); connections.append(fresh)
        fresh.connect("192.168.125.10", username="root", password=os.environ["LAB02_EVE_ROOT_PASSWORD"],
                      look_for_keys=False, allow_agent=False, timeout=10, auth_timeout=10, banner_timeout=10)
        report["checks"].append(command(fresh, ["true"]))
        key = paramiko.Ed25519Key.from_private_key_file(OPERATOR_KEY)
        soc = client(GUEST_PINS); connections.append(soc)
        soc.connect("192.168.125.20", username="lab02", pkey=key, look_for_keys=False, allow_agent=False,
                    timeout=10, auth_timeout=10, banner_timeout=10)
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.1", 22), ("192.168.125.1", 0))
        edge = client(GUEST_PINS); connections.append(edge)
        edge.connect("10.10.40.1", username="lab02", pkey=key, sock=channel, look_for_keys=False, allow_agent=False,
                     timeout=10, auth_timeout=10, banner_timeout=10)
        result = command(edge, ["hostname"])
        if result["stdout"].strip() != "EDGE":
            raise ValueError("Pinned target is not the expected EDGE guest")
        report["checks"].append(result)
        report["soc_host_key"] = fingerprint(soc)
        report["edge_host_key"] = fingerprint(edge)
        report["status"] = "owned_guard_applied_present_preflight_and_fresh_ssh_passed_packets_pending"
    except Exception as error:
        report["status"] = "failed_no_automatic_rollback"
        report["error"] = str(error)
    finally:
        for connection in reversed(connections):
            connection.close()
        report["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
        path = Path(__file__).with_name("host-guard-apply-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json")
        with path.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2); stream.write("\n")
        print(json.dumps({"report": str(path), "status": report["status"], "applied": report["applied"], "error": report.get("error")}))
    if report["status"].startswith("failed"):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
