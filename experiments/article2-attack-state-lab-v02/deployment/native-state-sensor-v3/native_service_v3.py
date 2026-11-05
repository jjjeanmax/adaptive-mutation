#!/usr/bin/python3
"""New bounded source: a DMZ worker holds one genuine delegated TLS session.

No listener runs on import. The reviewed CLI uses independently enrolled
root-owned code/config and a protected source emitter. Test-injected emitters
produce software traces only, never native/kernel-attested observations.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import math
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

from contract_v3 import (ASSETS, CODE, CONFIG, HEX64, IO_SECONDS, MAX_ACTIONS,
    MAX_REQUEST, MAX_RESPONSE, PORT, PRODUCER, SESSION_SECONDS, connection_id,
    outgoing_public_pin, process_identity, read_fixture, request_operation,
    strict_json, trusted_file, validate_config)


class Deadline:
    def __init__(self, *, expires=None):
        self.expires = time.monotonic() + SESSION_SECONDS if expires is None else expires

    def remaining(self):
        value = self.expires - time.monotonic()
        if value <= 0:raise TimeoutError("native-v3 absolute session deadline exceeded")
        return value

    def bind(self, channel):
        channel.settimeout(min(IO_SECONDS, self.remaining()))


def make_record(identity, session_id, operation, result, channel, **details):
    return {"schema_version": 3, "producer": PRODUCER, **identity,
            "session_id": session_id, "operation": operation, "result": result,
            "occurred_epoch": time.time(), "monotonic_ns": time.monotonic_ns(),
            "socket": channel, **details}


def server_context(config):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(config["ca_cert"])
    context.load_cert_chain(config["server_cert"], config["server_key"])
    return context


def peer_authorized(config, ip, der_cert):
    fingerprint = hashlib.sha256(der_cert).hexdigest()
    return any(row["ip"] == ip and row["certificate_sha256"] == fingerprint
               for row in config["allowed_peers"])


def read_message(channel, maximum, deadline):
    data = bytearray()
    while len(data) <= maximum:
        deadline.bind(channel)
        value = channel.recv(1)
        if not value:raise EOFError("native-v3 peer closed")
        if value == b"\n":
            value = strict_json(data)
            if not isinstance(value, dict):raise ValueError("native-v3 JSON object required")
            return value
        data.extend(value)
    raise ValueError("native-v3 message byte bound exceeded")


def write_message(channel, value, deadline):
    from contract_v3 import canonical
    raw = canonical(value) + b"\n"
    if len(raw) > MAX_RESPONSE:raise ValueError("native-v3 response byte bound exceeded")
    deadline.bind(channel)
    channel.sendall(raw)
    return len(raw)  # Application enqueue only; never remote delivery proof.


def bounded_native_connect(raw, deadline):
    """Linux blocking connect success is independently auditable, without polls."""
    remaining = min(IO_SECONDS, deadline.remaining())
    raw.setblocking(True)
    if os.name == "posix":
        seconds = int(remaining); micros = max(1, math.ceil((remaining - seconds) * 1e6))
        if micros >= 1000000:seconds += 1;micros = 0
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("@ll", seconds, micros))
    else:
        # Offline software fixtures on Windows do not assert Linux audit proof.
        raw.settimeout(remaining)
    raw.bind((ASSETS["DMZ"], 0))
    before = time.time()
    raw.connect((ASSETS["INTERNAL"], PORT))
    completed, mono = time.time(), time.monotonic_ns()
    deadline.bind(raw)
    return before, completed, mono


class DelegatedPeerSession:
    """At most one child socket for one parent; a failure is terminal.

    No fallback credential, silent reconnect, resumed SID, caller session ID,
    or synthetic activity is provided. Real child commands consume the same
    fixed bound as incoming commands, including its one open_session.
    """
    def __init__(self, config, identity, parent_session, incoming, peer_fingerprint, emitter, deadline):
        self.config, self.identity = config, identity
        self.parent_session, self.incoming = parent_session, incoming
        self.peer_fingerprint, self.emitter, self.deadline = peer_fingerprint, emitter, deadline
        self.channel = None; self.child_session_id = None; self.child_connection_id = None
        self._actions = 0; self._terminal = False; self._attempted = False

    def close(self):
        self._terminal = True
        channel, self.channel = self.channel, None
        if channel is not None:channel.close()

    def _open(self):
        if self._terminal or self._attempted:
            raise ValueError("delegated session is closed; reconnect is not enrolled")
        if self.config["asset_id"] != "DMZ":raise ValueError("delegation is DMZ-only")
        self._attempted = True
        rows = [row for row in self.emitter.enrollment["outgoing_credentials"]
                if row["peer_certificate_sha256"] == self.peer_fingerprint]
        if len(rows) != 1:raise ValueError("actual incoming TLS peer lacks one own-role credential mapping")
        choice = rows[0]
        selected = outgoing_public_pin(choice)
        key = tuple(self.identity[name] for name in ("boot_id", "process_ref")) + (self.parent_session,)
        self.emitter.selected_outgoing[key] = selected
        context = ssl.create_default_context(cafile=self.config["ca_cert"])
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(choice["certificate_path"], choice["private_key_path"])
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            before, completed, mono = bounded_native_connect(raw, self.deadline)
            self.channel = context.wrap_socket(raw, server_hostname="internal-native.lab02")
            client, server = self.channel.getsockname(), self.channel.getpeername()
            cid = connection_id(client, server)
            self._actions += 1
            write_message(self.channel, {"operation": "open_session"}, self.deadline)
            opened = read_message(self.channel, MAX_RESPONSE, self.deadline)
            if (set(opened) != {"result", "session_id", "connection_id"} or opened["result"] != "success"
                    or opened["connection_id"] != cid or not isinstance(opened["session_id"], str)
                    or not HEX64.fullmatch(opened["session_id"])):
                raise ValueError("actual delegated target session confirmation differs")
            self.child_session_id, self.child_connection_id = opened["session_id"], cid
            self.emitter.emit(make_record(self.identity, self.parent_session, "remote_connection", "success", self.incoming,
                occurred_epoch=completed, monotonic_ns=mono,
                remote_socket={"client": list(client), "server": list(server)}, connection_id=cid,
                auth_session_id=self.child_session_id, connect_started_epoch=before,
                connect_completed_epoch=completed, target_asset_id="INTERNAL"))
        except Exception:
            raw.close();self.close();raise

    def exchange(self, operation):
        if operation not in {"inventory", "read_fixture"}:
            raise ValueError("only actual delegated inventory or fixed fixture read allowed")
        if self._terminal:raise ValueError("delegated session is closed; reconnect is not enrolled")
        try:
            self.deadline.remaining()
            if self.channel is None:self._open()
            if self._actions >= MAX_ACTIONS:
                raise ValueError("delegated command capacity exceeded")
            self._actions += 1
            write_message(self.channel, {"operation": operation}, self.deadline)
            result = read_message(self.channel, MAX_RESPONSE, self.deadline)
            if operation == "inventory":
                if (set(result) != {"result", "inventory"} or result["result"] != "success"
                        or not isinstance(result["inventory"], dict)):
                    raise ValueError("actual delegated inventory response differs")
            else:
                if (set(result) != {"result", "bytes_read", "sha256", "content_base64"}
                        or result["result"] != "success" or type(result["bytes_read"]) is not int
                        or not 0 < result["bytes_read"] <= 4096
                        or not isinstance(result["sha256"], str) or not HEX64.fullmatch(result["sha256"])
                        or not isinstance(result["content_base64"], str)):
                    raise ValueError("actual delegated fixture response differs")
                content = base64.b64decode(result["content_base64"], validate=True)
                if len(content) != result["bytes_read"] or hashlib.sha256(content).hexdigest() != result["sha256"]:
                    raise ValueError("actual delegated fixture bytes differ")
            return result
        except Exception:
            self.close();raise


def run_worker(fd, config, *, emitter=None):
    if emitter is None:
        from producer_v3 import ContextEmitter
        emitter = ContextEmitter.protected()
    if emitter.enrollment["asset_id"] != config["asset_id"]:
        raise ValueError("native-v3 transport/context role mismatch")
    identity, session, deadline = process_identity(), secrets.token_hex(32), Deadline()
    opened = False; delegated = None
    try:
        with socket.socket(fileno=fd) as raw:
            deadline.bind(raw)
            client, server = raw.getpeername(), raw.getsockname()
            channel_fact = {"client": list(client), "server": list(server)}
            if server != (ASSETS[config["asset_id"]], PORT):
                raise ValueError("native-v3 worker does not own its enrolled socket tuple")
            try:authenticated = server_context(config).wrap_socket(raw, server_side=True)
            except ssl.SSLError:
                emitter.emit(make_record(identity, session, "authentication", "failure", channel_fact,
                                         reason="native_tls_handshake_failed"));return
            with authenticated as channel:
                cert = channel.getpeercert(binary_form=True)
                if not cert or not peer_authorized(config, client[0], cert):
                    emitter.emit(make_record(identity, session, "authentication", "failure", channel_fact,
                                             reason="peer_pin_or_address_mismatch"));return
                peer = hashlib.sha256(cert).hexdigest()
                emitter.emit(make_record(identity, session, "authentication", "success", channel_fact,
                                         peer_certificate_sha256=peer, tls_version=channel.version()))
                if config["asset_id"] == "DMZ":
                    delegated = DelegatedPeerSession(config, identity, session, channel_fact, peer, emitter, deadline)
                for _ in range(MAX_ACTIONS):
                    try:request = read_message(channel, MAX_REQUEST, deadline)
                    except EOFError:return
                    deadline.remaining()
                    operation = request_operation(request, asset=config["asset_id"], opened=opened)
                    if operation == "open_session":
                        emitter.emit(make_record(identity, session, "execution_context", "success", channel_fact))
                        emitter.emit(make_record(identity, session, "session_open", "success", channel_fact,
                            connection_id=connection_id(client, server), auth_session_id=session))
                        opened = True
                        response = {"result": "success", "session_id": session,
                                    "connection_id": connection_id(client, server)}
                    elif operation == "inventory":
                        before, before_mono = time.time(), time.monotonic_ns()
                        observed = os.uname()
                        emitter.emit(make_record(identity, session, "discovery_action", "success", channel_fact,
                            started_epoch=before, completed_epoch=time.time(), started_monotonic_ns=before_mono,
                            completed_monotonic_ns=time.monotonic_ns(), discovery="uname",
                            inventory={"system": observed.sysname, "node": observed.nodename,
                                       "release": observed.release, "machine": observed.machine}))
                        response = {"result": "success", "inventory": {"system": observed.sysname,
                            "node": observed.nodename, "release": observed.release, "machine": observed.machine}}
                    elif operation in {"remote_inventory", "remote_read_fixture"}:
                        response = delegated.exchange("inventory" if operation == "remote_inventory" else "read_fixture")
                    else:
                        before, before_mono = time.time(), time.monotonic_ns()
                        data, proof = read_fixture(config["fixture_sha256"])
                        emitter.emit(make_record(identity, session, "fixture_read", "success", channel_fact,
                            started_epoch=before, completed_epoch=time.time(), started_monotonic_ns=before_mono,
                            completed_monotonic_ns=time.monotonic_ns(), fixture=proof))
                        response = {"result": "success", "bytes_read": len(data), "sha256": proof["sha256"],
                                    "content_base64": base64.b64encode(data).decode("ascii")}
                    count = write_message(channel, response, deadline)
                    if operation == "read_fixture":
                        emitter.emit(make_record(identity, session, "response_queued", "success", channel_fact,
                            application_bytes_queued=count, transport_delivery_proven=False))
    finally:
        if delegated is not None:delegated.close()


def load_config():
    if os.name != "posix":raise ValueError("native-v3 enrolled Linux producer required")
    config = validate_config(strict_json(trusted_file(CONFIG)))
    if os.getuid() != config["uid"] or os.path.realpath(sys.executable) != config["python_executable"]:
        raise ValueError("native-v3 actual UID/interpreter differs from enrollment")
    for name in ("contract_v3.py", "native_service_v3.py", "producer_v3.py"):
        trusted_file(CODE / name)
    for name in ("server_cert", "server_key", "ca_cert"):
        trusted_file(config[name], secret=name.endswith("key"))
    return config


def serve(config):
    from producer_v3 import ContextEmitter
    protected = ContextEmitter.protected()
    if protected.enrollment["asset_id"] != config["asset_id"]:
        raise ValueError("native-v3 startup transport/context role mismatch")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((ASSETS[config["asset_id"]], PORT));listener.listen(1)
        while True:
            raw, _ = listener.accept()
            with raw:
                child = subprocess.Popen([config["python_executable"], str(CODE / "native_service_v3.py"),
                    "worker", "--fd", str(raw.fileno())], pass_fds=(raw.fileno(),), close_fds=True,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, start_new_session=True,
                    cwd=str(CODE), env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
                try:child.wait(timeout=SESSION_SECONDS + 2)
                except subprocess.TimeoutExpired:os.killpg(child.pid, signal.SIGKILL);child.wait(timeout=IO_SECONDS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "worker"));parser.add_argument("--fd", type=int)
    args = parser.parse_args();config = load_config()
    if args.mode == "serve" and args.fd is None:serve(config)
    elif args.mode == "worker" and args.fd is not None and args.fd >= 3:run_worker(args.fd, config)
    else:parser.error("only a real inherited accepted socket FD may start a worker")


if __name__ == "__main__":main()
