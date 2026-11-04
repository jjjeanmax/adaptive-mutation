"""Fixed operator-console contract; never derive attack state from these facts."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from pathlib import PurePosixPath
import re

LAB_UUID = "94871580-6c4a-417b-bd0b-ef8751df3ce3"
RUNTIME_ROOT = f"/opt/unetlab/tmp/0/{LAB_UUID}"
QEMU = "/opt/qemu-9.2.2/bin/qemu-system-x86_64"
NORMAL_CLIENT_SHA256 = "832b7121ca4c9c921bc976f77bc83407a2a1e717dca69c44ad8b4fcf91768349"
EXERCISE_CLIENT_SHA256 = "930a115fcdb1612bca6c43f5e4e6a3bcb5b5af2933488b6fcdc463d8504da4c2"
EXERCISE_MODES = ("normal", "normal_retry", "route_probe", "credential_probe")
TARGETS = {
    6: {"hostname": "USERS-QA", "mac": "52:54:20:02:02:00", "address": "10.10.20.10"},
    7: {"hostname": "EXT-ATTACKER", "mac": "52:54:20:02:01:00", "address": "198.18.0.10"},
}
USERS_CHAIN = (
    "/opt/unetlab/addons/qemu/linux-lab02-users/virtioa.qcow2",
    "/opt/unetlab/addons/qemu/.lab02-golden/common.qcow2",
    "/opt/unetlab/addons/qemu/.lab02-base/noble-server-cloudimg-amd64-20261017.img",
)
BACKING_HASHES = {
    USERS_CHAIN[0]: "2bee9a11798b1b1d282354fb4dfdb5c0572c5c8ac76afa7908d1bb26a3c2df60",
    USERS_CHAIN[1]: "660bca401cc0f596f649bd6734da68120741c9d5e99002cb8ab1e097ffe4d5b7",
    USERS_CHAIN[2]: "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94",
}


class Refused(ValueError):
    """Public failure reason, without raw process, terminal or secret contents."""


def pairs(value):
    parts = value.split(",")
    fields = {}
    for item in parts[1:]:
        key, separator, item_value = item.partition("=")
        if not key or key in fields:
            raise Refused("ambiguous_qemu_options")
        fields[key] = item_value if separator else True
    return parts[0], fields


def serial_endpoint(argv):
    serials = [argv[index + 1] for index, item in enumerate(argv[:-1]) if item == "-serial"]
    if len(serials) != 1:
        raise Refused("one_explicit_serial_device_required")
    value = serials[0]
    if value.startswith("telnet:"):
        endpoint, fields = pairs(value)
        match = re.fullmatch(r"telnet:127\.0\.0\.1:([0-9]{1,5})", endpoint)
        if (not match or set(fields) - {"server", "nowait", "wait"}
                or fields.get("server") not in (True, "on")
                or not (fields.get("nowait") is True or fields.get("wait") == "off")):
            raise Refused("explicit_loopback_telnet_server_required")
        port = int(match[1])
    elif value.startswith("chardev:"):
        identifier = value.removeprefix("chardev:")
        candidates = []
        for index, item in enumerate(argv[:-1]):
            if item == "-chardev":
                kind, fields = pairs(argv[index + 1])
                if fields.get("id") == identifier:
                    candidates.append((kind, fields))
        if len(candidates) != 1:
            raise Refused("serial_chardev_not_unique")
        kind, fields = candidates[0]
        if (kind != "socket" or fields.get("host") != "127.0.0.1"
                or fields.get("server") != "on" or fields.get("wait") != "off"
                or fields.get("telnet") != "on"
                or set(fields) - {"id", "host", "port", "server", "wait", "telnet"}):
            raise Refused("explicit_loopback_telnet_server_required")
        try:
            port = int(fields["port"])
        except (KeyError, ValueError):
            raise Refused("invalid_serial_port") from None
    else:
        raise Refused("unsupported_serial_transport")
    if not 1024 <= port <= 65535:
        raise Refused("invalid_serial_port")
    return {"host": "127.0.0.1", "port": port}


def validate_process(process, node):
    if type(node) is not int or node not in TARGETS:
        raise Refused("unsupported_operator_node")
    runtime = f"{RUNTIME_ROOT}/{node}"
    argv = process.get("argv")
    if (not isinstance(argv, list) or not argv or len(argv) > 256
            or any(not isinstance(item, str) or len(item) > 16384 for item in argv)):
        raise Refused("invalid_process_inventory")
    if argv[0] != QEMU or process.get("exe") not in (QEMU, runtime + QEMU):
        raise Refused("unrecognized_qemu_executable")
    if process.get("root") != runtime or process.get("cwd") not in (runtime, runtime + "/"):
        raise Refused("runtime_lab_or_node_mismatch")
    if any(type(process.get(key)) is not int or process[key] <= 0 for key in ("pid", "start_ticks")):
        raise Refused("process_identity_missing")
    netns = process.get("netns")
    if not isinstance(netns, str) or not re.fullmatch(r"net:\[[0-9]+\]", netns) or netns != process.get("host_netns"):
        raise Refused("serial_process_outside_host_network_namespace")
    macs = []
    for index, item in enumerate(argv[:-1]):
        if item == "-device":
            kind, fields = pairs(argv[index + 1])
            if "mac" in fields:
                if kind != "virtio-net-pci":
                    raise Refused("unrecognized_nic")
                macs.append(str(fields["mac"]).lower())
        elif item in ("-net", "-nic"):
            raise Refused("unreviewed_network_argument")
    if macs != [TARGETS[node]["mac"]]:
        raise Refused("wrong_or_extra_actor_nic")
    endpoint = serial_endpoint(argv)
    listeners = [entry for entry in process.get("listeners", []) if entry.get("port") == endpoint["port"]]
    if listeners != [endpoint]:
        raise Refused("serial_listener_not_exclusively_loopback")
    return {"node": node, "hostname": TARGETS[node]["hostname"], "pid": process["pid"],
            "start_ticks": process["start_ticks"], "runtime": runtime,
            "expected_mac": TARGETS[node]["mac"], "netns": netns, "serial": endpoint}


def select_process(processes, node):
    runtime = f"{RUNTIME_ROOT}/{node}"
    selected = [item for item in processes if item.get("root") == runtime
                or str(item.get("cwd", "")).rstrip("/") == runtime]
    if len(selected) != 1:
        raise Refused("target_qemu_process_not_unique")
    return validate_process(selected[0], node)


def validate_guest_identity(value, node):
    target = TARGETS[node]
    if not isinstance(value, dict) or set(value) != {"hostname", "user", "uid", "interfaces"}:
        raise Refused("unexpected_console_identity")
    if value["hostname"] != target["hostname"] or value["user"] != "lab02" or type(value["uid"]) is not int or value["uid"] <= 0:
        raise Refused("wrong_console_guest_or_user")
    interfaces = [item for item in value["interfaces"] if item.get("ifname") != "lo"]
    if len(interfaces) != 1 or interfaces[0].get("address") != target["mac"]:
        raise Refused("guest_nic_identity_mismatch")
    addresses = [item.get("local") for item in interfaces[0].get("addr_info", []) if item.get("family") == "inet"]
    if addresses != [target["address"]]:
        raise Refused("guest_ipv4_not_ready_or_unexpected")
    return {"hostname": value["hostname"], "user": "lab02", "mac": target["mac"], "ipv4": target["address"]}


def validate_normal_result(value):
    if not isinstance(value, dict) or set(value) != {"status", "observations"} or value["status"] != "three_https_transactions_completed":
        raise Refused("normal_transaction_failed")
    operations = [("GET", "/api/session"), ("POST", "/api/login"), ("GET", "/api/items")]
    records = value["observations"]
    if not isinstance(records, list) or len(records) != 3:
        raise Refused("unexpected_normal_operation_count")
    for record, operation in zip(records, operations):
        if (not isinstance(record, dict) or set(record) != {"method", "route", "status", "elapsed_s"}
                or (record["method"], record["route"]) != operation or record["status"] != 200
                or type(record["elapsed_s"]) not in (int, float)
                or not 0 <= record["elapsed_s"] <= 30):
            raise Refused("unexpected_normal_transaction_result")
    return value


def exercise_operations(mode):
    if mode not in EXERCISE_MODES:raise Refused("unsupported_exercise_mode")
    result = [("GET", "/api/session", 200)]
    if mode == "normal":
        return result + [("POST", "/api/login", 200), ("GET", "/api/items", 200)]
    if mode == "normal_retry":
        return result + [("POST", "/api/login", 401), ("POST", "/api/login", 200), ("GET", "/api/items", 200)]
    if mode == "route_probe":
        routes = ("/robots.txt", "/sitemap.xml", "/api/status", "/api/users",
                  "/api/admin", "/api/v1", "/api/config", "/api/version")
        return result + [("GET", route, 404) for route in routes]
    return result + [("POST", "/api/login", 401) for _ in range(8)]


def validate_exercise_result(value, mode):
    expected = exercise_operations(mode)
    if (not isinstance(value, dict) or set(value) != {"status", "observations"} or
            value["status"] != "bounded_https_sequence_completed" or
            not isinstance(value["observations"], list) or len(value["observations"]) != len(expected)):
        raise Refused("bounded_exercise_failed")
    for record, operation in zip(value["observations"], expected):
        if (not isinstance(record, dict) or set(record) != {"method", "route", "status", "elapsed_s"} or
                (record["method"], record["route"], record["status"]) != operation or
                type(record["status"]) is not int or type(record["elapsed_s"]) not in (int, float) or
                not math.isfinite(record["elapsed_s"]) or not 0 <= record["elapsed_s"] <= 30):
            raise Refused("unexpected_bounded_exercise_result")
    return value


def subset_credentials(value, username):
    if username not in ("alice", "bob") or not isinstance(value, dict) or set(value) != {"alice", "bob"}:
        raise Refused("unexpected_normal_user_source")
    if any(not isinstance(password, str) or not re.fullmatch(r"[A-Za-z0-9_-]{24,128}", password) for password in value.values()):
        raise Refused("invalid_normal_user_secret")
    return {username: value[username]}


def validate_users_chain(chain, runtime):
    expected_runtime = f"{RUNTIME_ROOT}/6"
    if str(PurePosixPath(runtime)) != expected_runtime or runtime != expected_runtime:
        raise Refused("only_actual_users_runtime_is_eligible")
    expected = (runtime + "/virtioa.qcow2", *USERS_CHAIN)
    if (not isinstance(chain, list) or len(chain) != len(expected)
            or [item.get("filename") for item in chain] != list(expected)
            or any(item.get("format") != "qcow2" for item in chain)):
        raise Refused("unexpected_users_backing_chain")
    return expected


def digest(data):
    return hashlib.sha256(data).hexdigest()
