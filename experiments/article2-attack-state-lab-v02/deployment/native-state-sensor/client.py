#!/usr/bin/python3
"""Bounded operator/normal-client stimulus. Its output is NOT native evidence."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import ssl
import time

from contract import ASSETS, INITIAL_PEERS, IO_SECONDS, MAX_ACTIONS, MAX_RESPONSE, PORT, request_operation
from service import read_message, write_message


def run(source_ip: str, credentials: Path, actions: list[str]) -> list[dict]:
    if source_ip not in INITIAL_PEERS or not 1 <= len(actions) < MAX_ACTIONS:
        raise ValueError("only fixed lab clients and one to seven fixed actions are allowed")
    for action in actions:
        request_operation({"operation": action}, asset="DMZ", opened=True)
    context = ssl.create_default_context(cafile=str(credentials / "ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(credentials / "client.crt"), str(credentials / "client.key"))
    receipts = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(IO_SECONDS)
        raw.bind((source_ip, 0))
        raw.connect((ASSETS["DMZ"], PORT))
        with context.wrap_socket(raw, server_hostname="dmz-native.lab02") as channel:
            for operation in ["open_session", *actions]:
                started = time.time()
                write_message(channel, {"operation": operation})
                response = read_message(channel, MAX_RESPONSE)
                # Test payload is never written to the operator/public receipt.
                response.pop("content_base64", None)
                receipts.append({"operation": operation, "operator_started_epoch": started,
                                 "operator_received_epoch": time.time(), "response": response,
                                 "native_evidence": False})
    return receipts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ip", choices=sorted(INITIAL_PEERS), required=True)
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("actions", nargs="+", choices=("inventory", "remote_inventory", "read_fixture"))
    args = parser.parse_args()
    print(json.dumps(run(args.source_ip, args.credentials, args.actions), sort_keys=True))


if __name__ == "__main__":
    main()
