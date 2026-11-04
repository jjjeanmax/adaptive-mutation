#!/usr/bin/python3
"""One fixed mTLS data-plane session worker; no command/shell execution API.

The listener and worker run as lab02data. Only the operator's reviewed systemd
unit can start the root-owned code/config. No listener is started on import.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time

from contract import (ASSETS, CODE, CONFIG, IO_SECONDS, MAX_ACTIONS, MAX_REQUEST,
                      MAX_RESPONSE, PORT, PRODUCER, SESSION_SECONDS, connection_id,
                      process_identity, read_fixture, request_operation,
                      trusted_file, validate_config)


def emit(record: dict) -> None:
    """Native journal socket gives journald the actual sender's PID/UID/cgroup.

    stdout forwarding by the parent would lose the worker's trusted _PID. No
    stdout fallback exists; lack of a native journal is a failed observation.
    """
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    message = ("PRIORITY=6\nSYSLOG_IDENTIFIER=lab02-native-state\nMESSAGE=" + payload + "\n").encode()
    if len(message) > MAX_RESPONSE:
        raise ValueError("journal record too large")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
        journal.settimeout(IO_SECONDS)
        journal.connect("/run/systemd/journal/socket")
        journal.sendall(message)


def make_record(identity: dict, session_id: str, operation: str, result: str,
                channel: dict, **details) -> dict:
    return {"schema_version": 1, "producer": PRODUCER, **identity,
            "session_id": session_id, "operation": operation, "result": result,
            "occurred_epoch": time.time(), "monotonic_ns": time.monotonic_ns(),
            "socket": channel, **details}


def server_context(config: dict) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(config["ca_cert"])
    context.load_cert_chain(config["server_cert"], config["server_key"])
    return context


def peer_authorized(config: dict, ip: str, der_cert: bytes) -> bool:
    fingerprint = hashlib.sha256(der_cert).hexdigest()
    return any(peer["ip"] == ip and peer["certificate_sha256"] == fingerprint
               for peer in config["allowed_peers"])


def read_message(channel: socket.socket, maximum: int) -> dict:
    # No buffered reader: it could consume a second command outside the bound.
    data = bytearray()
    while len(data) <= maximum:
        value = channel.recv(1)
        if not value:
            raise EOFError("native session closed")
        if value == b"\n":
            value = json.loads(data)
            if not isinstance(value, dict):
                raise ValueError("a JSON object is required")
            return value
        data.extend(value)
    raise ValueError("native message exceeds the fixed byte bound")


def write_message(channel: socket.socket, value: dict) -> int:
    data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(data) > MAX_RESPONSE:
        raise ValueError("native response exceeds the fixed byte bound")
    channel.sendall(data)
    # This is a TLS/application enqueue result, NOT an ACK or remote delivery.
    return len(data)


def bounded_native_connect(raw: socket.socket) -> tuple[float, float, int]:
    """Linux x86_64 kernel-completed connect, bounded without Python polling.

    Python timeout mode uses nonblocking connect/EINPROGRESS internally. Keep
    the kernel operation blocking under SO_SNDTIMEO; only a returned success is
    recorded. An expired connect may still raise EINPROGRESS, never success.
    """
    raw.setblocking(True)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("@ll", int(IO_SECONDS), 0))
    raw.bind((ASSETS["DMZ"], 0))
    before = time.time()
    raw.connect((ASSETS["INTERNAL"], PORT))
    completed, mono = time.time(), time.monotonic_ns()
    raw.settimeout(IO_SECONDS)
    return before, completed, mono


def remote_inventory(config: dict, identity: dict, session: str, incoming: dict) -> dict:
    if config["asset_id"] != "DMZ":
        raise ValueError("remote inventory is DMZ-only")
    context = ssl.create_default_context(cafile=config["ca_cert"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config["remote_client_cert"], config["remote_client_key"])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        connect_started_epoch, connected_epoch, connected_monotonic = bounded_native_connect(raw)
        with context.wrap_socket(raw, server_hostname="internal-native.lab02") as channel:
            client = channel.getsockname()
            server = channel.getpeername()
            cid = connection_id(client, server)
            write_message(channel, {"operation": "open_session"})
            opened = read_message(channel, MAX_RESPONSE)
            if (set(opened) != {"result", "session_id", "connection_id"}
                    or opened["result"] != "success" or opened["connection_id"] != cid
                    or not isinstance(opened["session_id"], str)
                    or len(opened["session_id"]) != 64):
                raise ValueError("target did not confirm the actual native session")
            emit(make_record(identity, session, "remote_connection", "success", incoming,
                             occurred_epoch=connected_epoch,
                             monotonic_ns=connected_monotonic,
                             remote_socket={"client": list(client), "server": list(server)},
                             connection_id=cid, auth_session_id=opened["session_id"],
                             connect_started_epoch=connect_started_epoch,
                             connect_completed_epoch=connected_epoch,
                             target_asset_id="INTERNAL"))
            write_message(channel, {"operation": "inventory"})
            result = read_message(channel, MAX_RESPONSE)
            if set(result) != {"result", "inventory"} or result["result"] != "success":
                raise ValueError("target inventory did not succeed")
            return result


def run_worker(fd: int, config: dict) -> None:
    identity = process_identity()
    session = secrets.token_hex(32)
    opened = False
    started = time.monotonic()
    with socket.socket(fileno=fd) as raw:
        raw.settimeout(IO_SECONDS)
        client, server = raw.getpeername(), raw.getsockname()
        channel_fact = {"client": list(client), "server": list(server)}
        if server != (ASSETS[config["asset_id"]], PORT):
            raise ValueError("worker does not own the fixed data-plane listener tuple")
        try:
            authenticated_channel = server_context(config).wrap_socket(raw, server_side=True)
        except ssl.SSLError:
            emit(make_record(identity, session, "authentication", "failure", channel_fact,
                             reason="native_tls_handshake_failed"))
            return
        with authenticated_channel as channel:
            cert = channel.getpeercert(binary_form=True)
            if not cert or not peer_authorized(config, client[0], cert):
                emit(make_record(identity, session, "authentication", "failure", channel_fact,
                                 reason="peer_pin_or_address_mismatch"))
                return
            fingerprint = hashlib.sha256(cert).hexdigest()
            emit(make_record(identity, session, "authentication", "success", channel_fact,
                             peer_certificate_sha256=fingerprint, tls_version=channel.version()))
            for _ in range(MAX_ACTIONS):
                if time.monotonic() - started > SESSION_SECONDS:
                    raise TimeoutError("session lifetime exceeded")
                try:
                    request = read_message(channel, MAX_REQUEST)
                except EOFError:
                    return
                operation = request_operation(request, asset=config["asset_id"], opened=opened)
                if operation == "open_session":
                    # Only now is the controlled initial foothold granted. The
                    # worker really EXECVEd; the collector must prove that too.
                    emit(make_record(identity, session, "execution_context", "success", channel_fact))
                    emit(make_record(identity, session, "session_open", "success", channel_fact,
                                     connection_id=connection_id(client, server),
                                     auth_session_id=session))
                    opened = True
                    response = {"result": "success", "session_id": session,
                                "connection_id": connection_id(client, server)}
                elif operation == "inventory":
                    before = time.time()
                    before_mono = time.monotonic_ns()
                    # uname is a real kernel discovery syscall, not a supplied
                    # endpoint or action name. Audit must independently see it.
                    observed = os.uname()
                    after = time.time()
                    emit(make_record(identity, session, "discovery_action", "success", channel_fact,
                                     started_epoch=before, completed_epoch=after,
                                     started_monotonic_ns=before_mono,
                                     completed_monotonic_ns=time.monotonic_ns(),
                                     discovery="uname", inventory={"system": observed.sysname,
                                     "node": observed.nodename, "release": observed.release,
                                     "machine": observed.machine}))
                    response = {"result": "success", "inventory": {"system": observed.sysname,
                                "node": observed.nodename, "release": observed.release,
                                "machine": observed.machine}}
                elif operation == "remote_inventory":
                    response = remote_inventory(config, identity, session, channel_fact)
                else:
                    before, before_mono = time.time(), time.monotonic_ns()
                    data, proof = read_fixture(config["fixture_sha256"])
                    emit(make_record(identity, session, "fixture_read", "success", channel_fact,
                                     started_epoch=before, completed_epoch=time.time(),
                                     started_monotonic_ns=before_mono,
                                     completed_monotonic_ns=time.monotonic_ns(), fixture=proof))
                    response = {"result": "success", "bytes_read": len(data),
                                "sha256": proof["sha256"],
                                "content_base64": base64.b64encode(data).decode("ascii")}
                count = write_message(channel, response)
                if operation == "read_fixture":
                    emit(make_record(identity, session, "response_queued", "success", channel_fact,
                                     application_bytes_queued=count, transport_delivery_proven=False))


def load_config() -> dict:
    trusted_file(CONFIG)
    config = validate_config(json.loads(Path(CONFIG).read_text()))
    if os.getuid() != config["uid"]:
        raise ValueError("service must run under its enrolled dedicated nonroot UID")
    if os.path.realpath(sys.executable) != config["python_executable"]:
        raise ValueError("interpreter differs from the reviewed audit enrollment")
    for name in ("contract.py", "service.py"):
        trusted_file(CODE / name)
    for key in ("server_cert", "server_key", "ca_cert", "remote_client_cert", "remote_client_key"):
        if config[key]:
            trusted_file(Path(config[key]), secret=key.endswith("key"))
    return config


def serve(config: dict) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((ASSETS[config["asset_id"]], PORT))
        listener.listen(1)
        while True:
            raw, _ = listener.accept()
            # Exactly one exec-created worker at a time, no thread/process pool.
            with raw:
                worker = subprocess.Popen([config["python_executable"], str(CODE / "service.py"),
                                           "worker", "--fd", str(raw.fileno())],
                                          pass_fds=(raw.fileno(),), close_fds=True,
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=None, start_new_session=True,
                                          env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                                          cwd=str(CODE))
                try:
                    worker.wait(timeout=SESSION_SECONDS + 2)
                except subprocess.TimeoutExpired:
                    os.killpg(worker.pid, signal.SIGKILL)
                    worker.wait(timeout=IO_SECONDS)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "worker"))
    parser.add_argument("--fd", type=int)
    args = parser.parse_args()
    config = load_config()
    if args.mode == "serve" and args.fd is None:
        serve(config)
    elif args.mode == "worker" and args.fd is not None and args.fd >= 3:
        run_worker(args.fd, config)
    else:
        parser.error("worker requires only the inherited accepted socket fd")


if __name__ == "__main__":
    main()
