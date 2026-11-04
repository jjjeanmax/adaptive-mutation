"""Windows supervisor tests use a test-only helper; no external download or F: writes."""

import json
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest


POWERSHELL = shutil.which("powershell.exe")
RUNNER = pathlib.Path(__file__).resolve().parents[1] / "deployment/eve-ng/continue-eve-download.ps1"
ISO_NAME = "eve-pro-prod-bm-7.4.0-2-full.iso"
SHA256 = "d87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0"


@unittest.skipUnless(POWERSHELL, "Windows PowerShell is required")
class EveDownloadRetryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="eve-retry-test-")
        self.root = pathlib.Path(self.temp.name)
        self.helper = self.root / "fake-helper.ps1"
        self.parts = self.root / ".parts" / f"{SHA256}-8"
        self.parts.mkdir(parents=True)
        self.saved = self.parts / "part-00.bin"
        self.saved.write_bytes(b"retained data")

    def tearDown(self):
        self.temp.cleanup()

    def write_helper(self, action):
        self.helper.write_text(
            'param([int]$Connections,[string]$IsoDirectory,[int]$ReadTimeoutSeconds)\n'
            '$ErrorActionPreference="Stop"\n'
            '$callsPath=Join-Path $IsoDirectory "calls.txt"\n'
            '[IO.File]::AppendAllText($callsPath,"call`n")\n'
            '$callCount=@(Get-Content -LiteralPath $callsPath).Count\n'
            + action + "\n",
            encoding="utf-8",
        )

    def command(self, attempts=3):
        return [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(RUNNER),
                "-LocalTest", "-TestRoot", str(self.root), "-HelperPath", str(self.helper),
                "-MaxAttempts", str(attempts), "-InitialBackoffSeconds", "1",
                "-MaxBackoffSeconds", "1", "-LockPollSeconds", "1"]

    def invoke(self, attempts=3):
        return subprocess.run(self.command(attempts), capture_output=True, text=True, timeout=30)

    def status(self):
        return json.loads((self.root / "continue-eve-download.status.json").read_text(encoding="utf-8-sig"))

    def calls(self):
        return len((self.root / "calls.txt").read_text().splitlines())

    def test_eof_retries_keep_existing_parts_and_complete(self):
        self.write_helper(
            'if ($callCount -lt 3) { throw "Received an unexpected EOF from the transport stream." }\n'
            f'Set-Content -LiteralPath (Join-Path $IsoDirectory "{ISO_NAME}") -Value "fake verified artifact"\n'
            'Write-Output "VERIFIED ISO: local test fixture"'
        )
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.calls(), 3)
        self.assertEqual(self.saved.read_bytes(), b"retained data")
        self.assertEqual(self.status()["status"], "verified")
        self.assertEqual(self.status()["attempt"], 3)

    def test_default_helper_resolves_beside_script_without_explicit_argument(self):
        self.write_helper(
            f'Set-Content -LiteralPath (Join-Path $IsoDirectory "{ISO_NAME}") -Value "fake verified artifact"\n'
            'Write-Output "VERIFIED ISO: adjacent local test fixture"'
        )
        adjacent_runner = self.root / RUNNER.name
        shutil.copyfile(RUNNER, adjacent_runner)
        shutil.copyfile(self.helper, self.root / "download-eve-iso-parallel.ps1")
        command = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(adjacent_runner),
                   "-LocalTest", "-TestRoot", str(self.root), "-MaxAttempts", "1"]
        self.assertNotIn("-HelperPath", command)
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.calls(), 1)
        self.assertEqual(self.status()["status"], "verified")
        self.assertEqual(self.status()["attempt"], 1)

    def test_repeated_eof_stops_at_attempt_limit(self):
        self.write_helper('throw "Received an unexpected EOF from the transport stream."')
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), 3)
        self.assertEqual(self.status()["status"], "failed")
        self.assertEqual(self.status()["attempt"], 3)
        self.assertFalse((self.root / ISO_NAME).exists())
        self.assertEqual(self.saved.read_bytes(), b"retained data")

    def test_integrity_storage_and_configuration_failures_are_terminal(self):
        for message in ("Assembled ISO checksum/size mismatch.", "Need space for range parts.",
                        "There is not enough space on the disk.",
                        "Invalid configuration: unsupported destination.", "Invalid HTTP range response."):
            with self.subTest(message=message):
                calls = self.root / "calls.txt"
                calls.unlink(missing_ok=True)
                self.write_helper(f'throw "{message}"')
                result = self.invoke(attempts=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.calls(), 1)
                self.assertEqual(self.status()["status"], "failed")
                self.assertEqual(self.status()["attempt"], 1)

    def test_successful_return_without_final_file_is_not_verified(self):
        self.write_helper('Write-Output "No final ISO"')
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), 1)
        self.assertEqual(self.status()["status"], "failed")

    def test_waiting_for_download_lock_does_not_consume_attempt(self):
        self.write_helper(
            f'Set-Content -LiteralPath (Join-Path $IsoDirectory "{ISO_NAME}") -Value "fake verified artifact"\n'
            'Write-Output "VERIFIED ISO: local test fixture"'
        )
        lock = self.parts / "download.lock"
        lock.write_bytes(b"lock")
        with lock.open("r+b"):
            process = subprocess.Popen(self.command(attempts=1), stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if (self.root / "continue-eve-download.status.json").exists():
                        status = self.status()
                        if status["status"] == "waiting_for_download":
                            break
                    if process.poll() is not None:
                        stdout, stderr = process.communicate()
                        self.fail(stdout + stderr)
                    time.sleep(0.05)
                else:
                    self.fail("Supervisor did not wait for the existing range lock")
                self.assertEqual(status["attempt"], 0)
                self.assertFalse((self.root / "calls.txt").exists())
            except BaseException:
                process.kill()
                process.communicate()
                raise
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertEqual(self.calls(), 1)
        self.assertEqual(self.status()["status"], "verified")
        self.assertEqual(self.status()["attempt"], 1)


if __name__ == "__main__":
    unittest.main()
