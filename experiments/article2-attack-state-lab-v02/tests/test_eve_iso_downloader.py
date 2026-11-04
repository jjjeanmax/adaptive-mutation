"""Exercise the optional Windows downloader against a local byte-range server."""

import hashlib
import http.server
import pathlib
import re
import shutil
import subprocess
import tempfile
import threading
import unittest


POWERSHELL = shutil.which("powershell.exe")
HELPER = pathlib.Path(__file__).resolve().parents[1] / "deployment/eve-ng/download-eve-iso-parallel.ps1"
PAYLOAD = bytes(range(256)) * 4096 + b"range-tail"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


@unittest.skipUnless(POWERSHELL, "Windows PowerShell is required")
class EveIsoDownloaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="eve-range-test-")
        self.root = pathlib.Path(self.temp.name)
        self.mode = "valid"
        self.requests = []
        self.stalled_once = False
        self.release_stall = threading.Event()
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                match = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
                if match is None:
                    self.send_error(400)
                    return
                start, end = map(int, match.groups())
                owner.requests.append((start, end))
                bad = owner.mode == "bad_probe" or (owner.mode == "bad_worker" and end != 0)
                body = PAYLOAD[start:end + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start + int(bad)}-{end}/{len(PAYLOAD)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    if owner.mode == "stall_once" and start == 0 and end != 0 and not owner.stalled_once:
                        owner.stalled_once = True
                        self.wfile.write(body[:4096])
                        self.wfile.flush()
                        owner.release_stall.wait(timeout=30)
                        self.wfile.write(body[4096:])
                        return
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.release_stall.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def invoke(self, digest=DIGEST, read_timeout=120):
        return subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(HELPER),
             "-Connections", "8", "-IsoDirectory", str(self.root),
             "-Url", f"http://127.0.0.1:{self.server.server_port}/test.iso",
             "-ExpectedBytes", str(len(PAYLOAD)), "-ExpectedSha256", digest,
             "-ReadTimeoutSeconds", str(read_timeout)],
            capture_output=True, text=True, timeout=90,
        )

    def test_parallel_resume_preserves_sequential_and_verifies_final(self):
        sequential = self.root / "eve-pro-prod-bm-7.4.0-2-full.iso.partial"
        sequential.write_bytes(b"old sequential bytes")
        chunk_size = (len(PAYLOAD) + 7) // 8
        parts = self.root / ".parts" / f"{DIGEST}-8"
        parts.mkdir(parents=True)
        (parts / "part-00.bin").write_bytes(PAYLOAD[:123])
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        final = self.root / "eve-pro-prod-bm-7.4.0-2-full.iso"
        self.assertEqual(final.read_bytes(), PAYLOAD)
        self.assertFalse(sequential.exists())
        self.assertEqual(final.with_suffix(".iso.sequential.partial").read_bytes(), b"old sequential bytes")
        self.assertIn((123, chunk_size - 1), self.requests)
        self.assertEqual(len([r for r in self.requests if r != (0, 0)]), 8)
        self.assertIn("VERIFIED ISO", result.stdout)
        before = len(self.requests)
        verified_again = self.invoke()
        self.assertEqual(verified_again.returncode, 0, verified_again.stderr)
        self.assertEqual(len(self.requests), before)

    def test_bad_probe_preserves_existing_partial(self):
        self.mode = "bad_probe"
        sequential = self.root / "eve-pro-prod-bm-7.4.0-2-full.iso.partial"
        sequential.write_bytes(b"preserve this")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sequential.read_bytes(), b"preserve this")
        self.assertFalse((self.root / ".parts").exists())

    def test_bad_worker_range_never_publishes_or_appends(self):
        self.mode = "bad_worker"
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "eve-pro-prod-bm-7.4.0-2-full.iso").exists())
        self.assertEqual(list(self.root.rglob("part-*.bin")), [])

    def test_hash_mismatch_keeps_assembly_and_parts_without_final(self):
        result = self.invoke(digest="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "eve-pro-prod-bm-7.4.0-2-full.iso").exists())
        self.assertEqual((self.root / "eve-pro-prod-bm-7.4.0-2-full.iso.assembling").read_bytes(), PAYLOAD)
        self.assertEqual(len(list(self.root.rglob("part-*.bin"))), 8)

    def test_stalled_body_retries_from_saved_prefix_and_verifies_hash(self):
        self.mode = "stall_once"
        result = self.invoke(read_timeout=1)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.stalled_once)
        chunk_size = (len(PAYLOAD) + 7) // 8
        self.assertIn((4096, chunk_size - 1), self.requests)
        final = self.root / "eve-pro-prod-bm-7.4.0-2-full.iso"
        self.assertEqual(hashlib.sha256(final.read_bytes()).hexdigest(), DIGEST)


if __name__ == "__main__":
    unittest.main()
