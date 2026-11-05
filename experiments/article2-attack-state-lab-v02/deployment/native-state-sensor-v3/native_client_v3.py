#!/usr/bin/python3
"""Private bounded native-V3 stimulus; receipts are never observations or GT."""
from __future__ import annotations

import argparse
import math
from pathlib import Path
import socket
import ssl
import time

from contract_v3 import (ASSETS, HEX64, INITIAL_PEERS, IO_SECONDS, MAX_ACTIONS,
    MAX_RESPONSE, PORT, canonical, connection_id, request_operation)
from native_service_v3 import Deadline, read_message, write_message


def run(source_ip, credentials, actions, *, interval_seconds=0.):
    if (source_ip not in INITIAL_PEERS or not isinstance(actions, list)
            or not 1 <= len(actions) < MAX_ACTIONS or type(interval_seconds) not in (int, float)
            or not math.isfinite(interval_seconds) or not 0 <= interval_seconds < IO_SECONDS):
        raise ValueError("fixed native client, one to seven actions and idle gap below three seconds required")
    for action in actions:request_operation({"operation": action}, asset="DMZ", opened=True)
    credentials = Path(credentials)
    context = ssl.create_default_context(cafile=str(credentials / "ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(credentials / "client.crt"), str(credentials / "client.key"))
    records = [];deadline = Deadline()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        deadline.bind(raw);raw.bind((source_ip, 0));raw.connect((ASSETS["DMZ"], PORT))
        with context.wrap_socket(raw, server_hostname="dmz-native.lab02") as channel:
            cid = connection_id(channel.getsockname(), channel.getpeername())
            for index, operation in enumerate(["open_session", *actions]):
                if index and interval_seconds:
                    if interval_seconds >= deadline.remaining():raise TimeoutError("native-v3 client deadline")
                    time.sleep(interval_seconds)
                started_wall, started_mono = time.time_ns(), time.monotonic_ns()
                write_message(channel, {"operation": operation}, deadline)
                response = read_message(channel, MAX_RESPONSE, deadline)
                if operation == "open_session" and (set(response) != {"result", "session_id", "connection_id"}
                        or response["result"] != "success" or response["connection_id"] != cid
                        or not isinstance(response["session_id"], str) or not HEX64.fullmatch(response["session_id"])):
                    raise ValueError("actual native-v3 parent session confirmation differs")
                # Private receipts retain only bounded public outcomes. Fixture
                # payload and arbitrary peer/body fields never enter output.
                if response.get("result") != "success":raise ValueError("native-v3 command failed")
                receipt = {"operation": operation, "operator_started_wall_ns": started_wall,
                    "operator_started_monotonic_ns": started_mono, "operator_return_wall_ns": time.time_ns(),
                    "operator_return_monotonic_ns": time.monotonic_ns(), "result": response["result"],
                    "native_evidence": False, "ground_truth": False}
                if operation == "open_session":receipt["response_session_claim"] = response["session_id"]
                records.append(receipt)
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ip", choices=sorted(INITIAL_PEERS), required=True)
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("--interval-seconds", type=float, default=0.)
    parser.add_argument("actions", nargs="+", choices=("inventory", "remote_inventory", "read_fixture", "remote_read_fixture"))
    args = parser.parse_args()
    print(canonical({"schema_version": 3, "kind": "private_native_v3_operator_receipts",
        "records": run(args.source_ip, args.credentials, args.actions, interval_seconds=args.interval_seconds),
        "native_evidence": False, "ground_truth": False}).decode("ascii"))


if __name__ == "__main__":main()
