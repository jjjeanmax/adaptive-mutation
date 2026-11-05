"""Real local mTLS software fixtures, never kernel traces or accuracy evidence.

Loopback addresses, temporary PKI/custody and Windows process/uname shims are
explicit test dependencies. The exact fixture inode has an explicit simulated
owner report: ordinary CI users cannot create a real root-owned file. Actual
TLS, file I/O, type/link/mode/size and digest checks remain in use. Production
Linux CLI paths/pins and its root-ownership guard remain unchanged.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deployment/native-state-sensor-v3"
sys.path.insert(0, str(SOURCE))
import contract_v3 as contract
import native_service_v3 as service
import native_client_v3 as client


class _FixtureOwnerReport:
    """Only an exact test artifact's owner differs from the real fstat report."""
    __slots__ = ("_actual", "st_uid")

    def __init__(self, actual, uid):self._actual, self.st_uid = actual, uid

    def __getattr__(self, name):return getattr(self._actual, name)


def fixture_owner_report(path, uid):
    """Explicit software custody boundary; no chmod/chown or production bypass.

    Match the actual device/inode so other file/socket FD reports are unchanged.
    Preserve every other real stat field and all actual read operations.
    """
    target = Path(path).stat();actual_fstat = os.fstat
    def reported(fd):
        info = actual_fstat(fd)
        return (_FixtureOwnerReport(info, uid) if (info.st_dev, info.st_ino) ==
                (target.st_dev, target.st_ino) else info)
    return patch.object(contract.os, "fstat", side_effect=reported)


class Harness:
    def __init__(self, test, *, io_seconds=3., session_seconds=20., bad_fixture=False, bad_peer=False,
                 missing_mapping=False):
        self.test = test;self.events = [];self.errors = [];self.lock = threading.Lock()
        self.missing_mapping = missing_mapping
        self.accepted = {"DMZ": 0, "INTERNAL": 0};self.finished = {"DMZ": 0, "INTERNAL": 0}
        self.stop = threading.Event();self.workers = [];self.acceptors = [];self.listeners = []
        self.maps = {"DMZ": "127.0.0.1", "INTERNAL": "127.0.0.2"}
        first = socket.socket();first.bind((self.maps["DMZ"], 0));self.port = first.getsockname()[1]
        second = socket.socket();second.bind((self.maps["INTERNAL"], self.port))
        self.listeners = [first, second]
        for listener in self.listeners:listener.listen(5);listener.settimeout(.1)
        self.patches = [patch.object(service, "ASSETS", self.maps), patch.object(contract, "ASSETS", self.maps),
            patch.object(client, "ASSETS", self.maps), patch.object(service, "PORT", self.port),
            patch.object(contract, "PORT", self.port), patch.object(client, "PORT", self.port),
            patch.object(client, "INITIAL_PEERS", {"127.0.0.3"}),
            patch.object(service, "IO_SECONDS", io_seconds), patch.object(service, "SESSION_SECONDS", session_seconds),
            patch.object(contract, "FIXTURE", test.fixture_path),
            fixture_owner_report(test.fixture_path, 0),
            patch.object(service, "process_identity", lambda: {"boot_id": "a"*32, "pid": os.getpid(),
                "start_ticks": 1, "process_ref": str(os.getpid()) + ":1"}),
            patch.object(service, "outgoing_public_pin", self.actual_fixture_pin)]
        if not hasattr(os, "uname"):
            observed = platform.uname()
            self.patches.append(patch.object(service.os, "uname", lambda: SimpleNamespace(
                sysname=observed.system, nodename=observed.node, release=observed.release, machine=observed.machine), create=True))
        for replacement in self.patches:replacement.start()
        self.configs = {asset: {"asset_id": asset, "ca_cert": str(test.pki / "ca.crt"),
            "server_cert": str(test.pki / "server.crt"), "server_key": str(test.pki / "server.key"),
            "fixture_sha256": "0"*64 if bad_fixture and asset == "INTERNAL" else test.fixture_sha,
            "allowed_peers": [{"ip": "127.0.0.3" if asset == "DMZ" else "127.0.0.1",
                "certificate_sha256": "0"*64 if bad_peer and asset == "DMZ" else test.pins["qa" if asset == "DMZ" else "svc"]}]}
            for asset in self.maps}
        for asset, listener in zip(self.maps, self.listeners):
            thread = threading.Thread(target=self.accept, args=(asset, listener), daemon=True)
            thread.start();self.acceptors.append(thread)

    def actual_fixture_pin(self, entry):
        # Explicit temporary fixture custody; actual PEM fingerprint + TLS
        # verification still run. This never emits a protected source proof.
        actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(entry["certificate_path"]).read_text())).hexdigest()
        if actual != entry["certificate_sha256"]:raise ValueError("fixture certificate changed")
        return actual

    def accept(self, asset, listener):
        while not self.stop.is_set():
            try:raw, _ = listener.accept()
            except socket.timeout:continue
            except OSError:return
            with self.lock:self.accepted[asset] += 1
            thread = threading.Thread(target=self.worker, args=(asset, raw.detach()), daemon=True)
            self.workers.append(thread);thread.start()

    def worker(self, asset, fd):
        outer = self
        class Emitter:
            def __init__(self):
                self.selected_outgoing = {}
                self.enrollment = {"asset_id": asset, "outgoing_credentials": [] if asset == "INTERNAL" or outer.missing_mapping else [{
                    "peer_certificate_sha256": outer.test.pins["qa"], "certificate_sha256": outer.test.pins["svc"],
                    "certificate_path": str(outer.test.pki / "svc.crt"), "private_key_path": str(outer.test.pki / "svc.key")}]}
            def emit(self, value):
                with outer.lock:outer.events.append((asset, copy.deepcopy(value)))
        try:service.run_worker(fd, self.configs[asset], emitter=Emitter())
        except Exception as exc:
            with self.lock:self.errors.append((asset, type(exc).__name__, str(exc)))
        finally:
            with self.lock:self.finished[asset] += 1

    def connect(self):
        context = ssl.create_default_context(cafile=str(self.test.pki / "ca.crt"))
        context.load_cert_chain(str(self.test.pki / "qa.crt"), str(self.test.pki / "qa.key"))
        raw = socket.socket();raw.settimeout(3);raw.bind(("127.0.0.3", 0));raw.connect(("127.0.0.1", self.port))
        return context.wrap_socket(raw, server_hostname="dmz-native.lab02")

    def wait(self, predicate, seconds=3):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():return True
            time.sleep(.01)
        return predicate()

    def close(self):
        self.stop.set()
        for listener in self.listeners:listener.close()
        for thread in self.acceptors + self.workers:thread.join(3.5)
        for replacement in reversed(self.patches):replacement.stop()


class NativePersistentTLSV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory();cls.pki = Path(cls.temporary.name)
        executable = shutil.which("openssl") or str(Path(r"C:\Program Files\Git\usr\bin\openssl.exe"))
        if not Path(executable).is_file():raise unittest.SkipTest("OpenSSL software-fixture dependency missing")
        def run(*args):subprocess.run([executable, *args], check=True, capture_output=True, timeout=15)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=native-v3-offline-ca",
            "-keyout", str(cls.pki / "ca.key"), "-out", str(cls.pki / "ca.crt"))
        for name in ("server", "qa", "svc"):
            run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+name,
                "-keyout", str(cls.pki / (name+".key")), "-out", str(cls.pki / (name+".csr")))
            extensions = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=" + (
                "serverAuth\nsubjectAltName=DNS:internal-native.lab02,DNS:dmz-native.lab02\n" if name == "server" else "clientAuth\n")
            (cls.pki / "extension.cnf").write_text(extensions)
            run("x509", "-req", "-in", str(cls.pki / (name+".csr")), "-CA", str(cls.pki / "ca.crt"),
                "-CAkey", str(cls.pki / "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", str(cls.pki / "extension.cnf"),
                "-out", str(cls.pki / (name+".crt")))
        cls.pins = {name: hashlib.sha256(ssl.PEM_cert_to_DER_cert((cls.pki / (name+".crt")).read_text())).hexdigest()
                    for name in ("qa", "svc")}
        cls.fixture_path = cls.pki / "fixture.bin";cls.fixture_path.write_bytes(b"OFFLINE-FIXTURE-CONTENT-DO-NOT-LOG")
        cls.fixture_sha = hashlib.sha256(cls.fixture_path.read_bytes()).hexdigest()
        cls.fixture_path.chmod(stat.S_IREAD)
        cls.credentials = cls.pki / "client";cls.credentials.mkdir()
        for source, target in (("ca.crt", "ca.crt"), ("qa.crt", "client.crt"), ("qa.key", "client.key")):
            shutil.copy2(cls.pki / source, cls.credentials / target)

    @classmethod
    def tearDownClass(cls):
        cls.fixture_path.chmod(stat.S_IWRITE | stat.S_IREAD);cls.temporary.cleanup()

    def harness(self, **options):
        value = Harness(self, **options);self.addCleanup(value.close);return value

    @staticmethod
    def command(channel, operation):
        deadline = service.Deadline()
        service.write_message(channel, {"operation": operation}, deadline)
        return service.read_message(channel, contract.MAX_RESPONSE, deadline)

    def test_real_tls_inventory_and_remote_reads_share_one_genuine_child_session(self):
        harness = self.harness()
        rows = client.run("127.0.0.3", self.credentials,
            ["remote_inventory", "remote_inventory", "remote_inventory", "remote_read_fixture", "remote_read_fixture", "read_fixture"],
            interval_seconds=.02)
        self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == harness.finished["INTERNAL"] == 1))
        self.assertEqual(harness.accepted, {"DMZ": 1, "INTERNAL": 1});self.assertEqual(harness.errors, [])
        child = [row for asset, row in harness.events if asset == "INTERNAL"]
        parent = [row for asset, row in harness.events if asset == "DMZ"]
        self.assertEqual(len({row["session_id"] for row in child}), 1)
        self.assertNotEqual(child[0]["session_id"], parent[0]["session_id"])
        self.assertEqual(sum(row["operation"] == "discovery_action" for row in child), 3)
        self.assertEqual(sum(row["operation"] == "fixture_read" for row in child), 2)
        self.assertEqual(sum(row["operation"] == "fixture_read" for row in parent), 1)
        links = [row for row in parent if row["operation"] == "remote_connection"]
        self.assertEqual(len(links), 1);self.assertEqual(links[0]["auth_session_id"], child[0]["session_id"])
        opened = next(row for row in child if row["operation"] == "session_open")
        self.assertEqual(links[0]["connection_id"], opened["connection_id"])
        self.assertEqual(links[0]["remote_socket"], child[0]["socket"])
        self.assertEqual(child[0]["peer_certificate_sha256"], self.pins["svc"])
        self.assertEqual(parent[0]["peer_certificate_sha256"], self.pins["qa"])
        self.assertTrue(all(row["schema_version"] == 3 and row["producer"] == contract.PRODUCER for _, row in harness.events))
        self.assertTrue(all("phase" not in row and "state" not in row for _, row in harness.events))
        self.assertNotIn("OFFLINE-FIXTURE-CONTENT", json.dumps(rows))
        self.assertTrue(all(row["native_evidence"] is False and row["ground_truth"] is False for row in rows))

    def test_new_parent_connection_creates_distinct_child_instead_of_resuming_or_aliasing(self):
        harness = self.harness()
        for _ in range(2):
            client.run("127.0.0.3", self.credentials, ["remote_inventory", "remote_read_fixture"])
        self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == harness.finished["INTERNAL"] == 2))
        child_sids = [row["session_id"] for asset, row in harness.events if asset == "INTERNAL" and row["operation"] == "session_open"]
        self.assertEqual(len(set(child_sids)), 2);self.assertEqual(harness.accepted["INTERNAL"], 2)

    def test_eof_closes_held_child_without_fabricating_idle_or_extra_actions(self):
        harness = self.harness()
        channel = harness.connect()
        self.command(channel, "open_session");self.command(channel, "remote_inventory")
        channel.close()
        self.assertTrue(harness.wait(lambda: harness.finished["INTERNAL"] == 1))
        before = len(harness.events);time.sleep(.05)
        self.assertEqual(len(harness.events), before)
        self.assertFalse(any(row["operation"] in {"idle", "heartbeat", "q0"} for _, row in harness.events))

    def test_eight_command_bound_closes_parent_and_child_without_reconnect(self):
        harness = self.harness()
        with harness.connect() as channel:
            self.command(channel, "open_session")
            for _ in range(7):self.command(channel, "remote_inventory")
            with self.assertRaises((EOFError, OSError, ssl.SSLError)):
                self.command(channel, "remote_inventory")
        self.assertTrue(harness.wait(lambda: harness.finished["INTERNAL"] == 1))
        self.assertEqual(harness.accepted["INTERNAL"], 1)
        self.assertEqual(sum(asset == "INTERNAL" and row["operation"] == "discovery_action"
                             for asset, row in harness.events), 7)

    def test_idle_io_expiry_is_real_close_and_never_silent_reconnection(self):
        harness = self.harness(io_seconds=.25)
        with harness.connect() as channel:
            self.command(channel, "open_session");self.command(channel, "remote_inventory")
            self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == harness.finished["INTERNAL"] == 1))
            with self.assertRaises((EOFError, OSError, ssl.SSLError)):
                self.command(channel, "remote_inventory")
        self.assertEqual(harness.accepted["INTERNAL"], 1)

    def test_absolute_deadline_expires_even_when_io_keeps_coming(self):
        harness = self.harness(io_seconds=.25, session_seconds=.4)
        successes = 0
        with harness.connect() as channel:
            self.command(channel, "open_session");self.command(channel, "remote_inventory")
            # Repeated real commands prevent an idle .25 s gap. The shorter
            # absolute lifetime must terminate before the eight-command cap.
            for _ in range(6):
                time.sleep(.08)
                try:self.command(channel, "remote_inventory");successes += 1
                except (EOFError, OSError, ssl.SSLError, TimeoutError):break
            else:self.fail("absolute deadline did not end the active session")
        self.assertLess(successes, 6)
        self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == harness.finished["INTERNAL"] == 1))
        self.assertEqual(harness.accepted["INTERNAL"], 1)

    def test_child_fixture_guard_failure_has_no_successful_read_or_reconnect(self):
        harness = self.harness(bad_fixture=True)
        with harness.connect() as channel:
            self.command(channel, "open_session");self.command(channel, "remote_inventory")
            with self.assertRaises((EOFError, OSError, ssl.SSLError)):
                self.command(channel, "remote_read_fixture")
        self.assertTrue(harness.wait(lambda: harness.finished["INTERNAL"] == 1))
        self.assertFalse(any(row["operation"] == "fixture_read" for _, row in harness.events))
        self.assertEqual(harness.accepted["INTERNAL"], 1)

    def test_wrong_actual_tls_peer_pin_never_opens_or_delegates_session(self):
        harness = self.harness(bad_peer=True)
        with harness.connect() as channel:
            with self.assertRaises((EOFError, OSError, ssl.SSLError)):
                self.command(channel, "open_session")
        self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == 1))
        self.assertEqual(harness.accepted["INTERNAL"], 0)
        self.assertEqual(len(harness.events), 1)
        self.assertEqual(harness.events[0][1]["result"], "failure")

    def test_missing_own_role_outgoing_mapping_never_falls_back_to_another_credential(self):
        harness = self.harness(missing_mapping=True)
        with harness.connect() as channel:
            self.command(channel, "open_session")
            with self.assertRaises((EOFError, OSError, ssl.SSLError)):
                self.command(channel, "remote_inventory")
        self.assertTrue(harness.wait(lambda: harness.finished["DMZ"] == 1))
        self.assertEqual(harness.accepted["INTERNAL"], 0)
        self.assertFalse(any(row["operation"] == "remote_connection" for _, row in harness.events))

    def test_transport_contract_refuses_old_revision_extra_fields_and_wrong_role_paths(self):
        value = {"schema_version": 3, "asset_id": "DMZ", "uid": 62020,
            "python_executable": "/usr/bin/python3.12", "fixture_sha256": "a"*64,
            "allowed_peers": [{"ip": "10.10.20.10", "certificate_sha256": "b"*64}],
            "server_cert": "/etc/lab02-native/server.crt", "server_key": "/etc/lab02-native/server.key",
            "ca_cert": "/etc/lab02-native/ca.crt"}
        self.assertEqual(contract.validate_config(value), value)
        for key, invalid in (("schema_version", 2), ("schema_version", 3.), ("uid", 0),
                             ("server_key", "/tmp/caller-key"), ("phase", "q4"),
                             ("remote_client_key", "/etc/lab02-native/remote-client.key")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed = copy.deepcopy(value);changed[key] = invalid;contract.validate_config(changed)

    def test_no_session_or_phase_hints_and_no_delegation_from_child_are_accepted(self):
        for request in ({"operation": "inventory", "session_id": "a"*64},
                        {"operation": "inventory", "phase": "q4"},
                        {"operation": "remote_read_fixture"}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                contract.request_operation(request, asset="INTERNAL", opened=True)
        for invalid in (float("nan"), 3., -1.):
            with self.assertRaises(ValueError):
                client.run("127.0.0.3", self.credentials, ["inventory"], interval_seconds=invalid)

    def test_fixture_guard_rejects_writable_oversized_or_wrong_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixed.bin";path.write_bytes(b"test")
            with patch.object(contract, "FIXTURE", path), fixture_owner_report(path, 0):
                with self.assertRaisesRegex(ValueError, "custody"):
                    contract.read_fixture(hashlib.sha256(b"test").hexdigest())
                path.chmod(stat.S_IREAD)
                try:
                    with self.assertRaisesRegex(ValueError, "digest"):
                        contract.read_fixture("0"*64)
                finally:path.chmod(stat.S_IWRITE | stat.S_IREAD)
                path.write_bytes(b"x" * (contract.MAX_FIXTURE + 1));path.chmod(stat.S_IREAD)
                try:
                    with self.assertRaisesRegex(ValueError, "size"):
                        contract.read_fixture("0"*64)
                finally:path.chmod(stat.S_IWRITE | stat.S_IREAD)

    def test_fixture_production_guard_still_refuses_nonroot_owner_with_valid_bytes_and_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixed.bin";path.write_bytes(b"actual-file-bytes")
            unrelated = Path(temporary) / "unrelated.bin";unrelated.write_bytes(b"other")
            expected = hashlib.sha256(path.read_bytes()).hexdigest();path.chmod(stat.S_IREAD)
            try:
                with patch.object(contract, "FIXTURE", path), fixture_owner_report(path, 1000):
                    with self.assertRaisesRegex(ValueError, "custody"):
                        contract.read_fixture(expected)
                with unrelated.open("rb") as other:
                    actual_owner = os.fstat(other.fileno()).st_uid
                    with patch.object(contract, "FIXTURE", path), fixture_owner_report(path, 0):
                        data, proof = contract.read_fixture(expected)
                        self.assertEqual(data, b"actual-file-bytes")
                        self.assertEqual(proof["bytes_read"], len(data))
                        self.assertEqual(os.fstat(other.fileno()).st_uid, actual_owner)
            finally:path.chmod(stat.S_IWRITE | stat.S_IREAD)


if __name__ == "__main__":unittest.main()
