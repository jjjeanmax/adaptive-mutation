"""Actual local file races; no client HTTP, VM, source or credential operations."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "deployment/eve-ng-operator"))
sys.path.insert(0, str(LAB / "deployment/corporate-services-v4"))
import atomic_control_token_v4 as publisher
import development_background_v4 as legacy

NAME = "continue-background-v4.json"
PAYLOAD = b'{"nonce":"owned-test-nonce"}\n'


class AtomicControlGrammarTests(unittest.TestCase):
    def test_exact_embeddable_source_is_function_only_and_matches_pin(self):
        namespace = {}
        exec(publisher.ATOMIC_CONTROL_PUBLISHER_SOURCE, namespace)
        self.assertTrue(callable(namespace["atomic_control_token"]))
        self.assertEqual(hashlib.sha256(publisher.ATOMIC_CONTROL_PUBLISHER_SOURCE.encode()).hexdigest(),
                         publisher.ATOMIC_CONTROL_PUBLISHER_SHA256)
        with self.assertRaisesRegex(ValueError, "closed_owned"):
            publisher.atomic_control_token("/unused", "../" + NAME, PAYLOAD, uid=0, gid=0)
        for value in (b"", b"x" * 4097, "not-bytes"):
            with self.assertRaisesRegex(ValueError, "bounded_nonempty"):
                publisher.atomic_control_token("/unused", NAME, value, uid=0, gid=0)

    def test_original_gate_really_observes_nonatomic_empty_file(self):
        with tempfile.TemporaryDirectory(prefix="lab02-control-race-") as name:
            root = Path(name)
            with ThreadPoolExecutor(max_workers=1) as pool:
                reader = pool.submit(legacy.gate, root, "owned-test-nonce", 3)
                deadline = time.monotonic() + 2
                while not (root / "ready-background-v4.json").exists():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.001)
                with (root / NAME).open("xb") as token:
                    with self.assertRaises(json.JSONDecodeError):
                        reader.result(timeout=2)
                    token.write(PAYLOAD)


@unittest.skipUnless(os.name == "posix", "requires real POSIX FD-relative ownership and link publication")
class AtomicOwnedControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lab02-atomic-control-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.uid, self.gid = os.getuid(), os.getgid()

    def publish(self, name=NAME):
        return publisher.atomic_control_token(self.root, name, PAYLOAD, uid=self.uid, gid=self.gid)

    def test_reader_sees_neither_partial_bytes_nor_preownership_payload(self):
        real_write, real_chown = os.write, os.fchown
        partial, written_owner = threading.Event(), threading.Event()
        resume_write, resume_owner = threading.Event(), threading.Event()
        first = True

        def partial_write(fd, data):
            nonlocal first
            if first:
                first = False
                result = real_write(fd, data[:1])
                partial.set()
                if not resume_write.wait(3):
                    raise TimeoutError("test_partial_write_barrier")
                return result
            return real_write(fd, data)

        def owned_pause(fd, uid, gid):
            real_chown(fd, uid, gid)
            actual = os.fstat(fd)
            self.assertEqual((actual.st_uid, actual.st_gid), (self.uid, self.gid))
            written_owner.set()
            if not resume_owner.wait(3):
                raise TimeoutError("test_owner_barrier")

        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(legacy.gate, self.root, "owned-test-nonce", 8)
            with patch("os.write", side_effect=partial_write), patch("os.fchown", side_effect=owned_pause):
                writer = pool.submit(self.publish)
                try:
                    self.assertTrue(partial.wait(3))
                    self.assertFalse((self.root / NAME).exists())
                    self.assertFalse(reader.done())
                    resume_write.set()
                    self.assertTrue(written_owner.wait(3))
                    self.assertFalse((self.root / NAME).exists())
                    self.assertFalse(reader.done())
                finally:
                    resume_write.set()
                    resume_owner.set()
                self.assertTrue(writer.result(timeout=3)["published"])
                reader.result(timeout=3)
        target = self.root / NAME
        self.assertEqual(target.read_bytes(), PAYLOAD)
        info = target.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777, info.st_nlink),
                         (self.uid, self.gid, 0o600, 1))
        self.assertFalse(list(self.root.glob(".root-control-*")))

    def test_existing_target_bytes_and_inode_are_never_overwritten(self):
        target = self.root / NAME
        target.write_bytes(b"original")
        before = target.stat()
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(target.read_bytes(), b"original")
        self.assertEqual(target.stat().st_ino, before.st_ino)
        self.assertFalse(list(self.root.glob(".root-control-*")))

    def test_competing_target_at_link_refuses_and_preserves_winner(self):
        real_link = os.link

        def competitor(*args, **kwargs):
            (self.root / NAME).write_bytes(b"competing-control")
            return real_link(*args, **kwargs)

        with patch("os.link", side_effect=competitor), self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual((self.root / NAME).read_bytes(), b"competing-control")
        self.assertFalse(list(self.root.glob(".root-control-*")))

    def test_zero_progress_and_fchown_failures_leave_no_visible_token(self):
        for operation, replacement in (("os.write", lambda *_: 0),
                                       ("os.fchown", lambda *_: (_ for _ in ()).throw(PermissionError()))):
            with self.subTest(operation=operation), patch(operation, side_effect=replacement):
                with self.assertRaises(OSError):
                    self.publish()
            self.assertFalse((self.root / NAME).exists())
            self.assertFalse(list(self.root.glob(".root-control-*")))

    def test_symlink_directory_and_target_are_not_followed(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            publisher.atomic_control_token(alias, NAME, PAYLOAD, uid=self.uid, gid=self.gid)
        target = self.root / NAME
        target.symlink_to(self.root / "missing")
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertTrue(target.is_symlink())
        self.assertFalse((self.root / "missing").exists())


if __name__ == "__main__":
    unittest.main()
