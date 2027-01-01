"""up, preflight and down with a scripted stand-in for the docker program.

Docker is absent on the development machine.  This test walks the Python code
of the Docker subcommands with plausible command outputs, so that the first
run on CI does not stop at a trivial programming error.  It says nothing about
real Docker behaviour."""
import contextlib
import io
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from support import a1exec

S = a1exec.DockerStand
BY_CONTAINER = {name: key for key, name in S.CONTAINERS.items()}


class FakeDocker:
    def __init__(self, live: Path):
        self.live, self.net_exists, self.alias = live, False, "A"
        self.connected = {"A": True, "B": True}
        self.calls, self.compose_env, self.others = [], None, []

    def state(self, also_ip):
        inst = self.alias
        hit = {"outcome": "ok", "responder_instance": inst, "attempted_ip": S.IPS[inst]} if inst else {"outcome": "dns_error"}
        also = None
        if also_ip:
            key = next(k for k in "AB" if S.IPS[k] == also_ip)
            also = {"outcome": "ok" if self.connected[key] else "deadline_exceeded", "attempted_ip": also_ip}
        return {"resolved": {"status": "ok", "ip": S.IPS[inst] if inst else None, "error": None},
                "direct": hit, "gateway": hit, "also": also}

    def write_logs(self, container):
        inst = self.alias
        if inst is None:
            return
        with open(self.live / "gateway" / "gateway.jsonl", "a") as handle:
            handle.write(json.dumps({"ts": time.time(), "path": "/resource", "status": 200, "backend": inst}) + "\n")
        with open(self.live / ("target_%s" % inst.lower()) / ("target_%s.jsonl" % inst), "a") as handle:
            for ip in (S.IPS[BY_CONTAINER[container]], S.IPS["gateway"]):
                handle.write(json.dumps({"instance": inst, "client_ip": ip, "path": "/resource", "status": 200}) + "\n")

    def __call__(self, argv, capture_output=True, text=True, timeout=None, env=None,
                 encoding=None, errors=None):
        self.calls.append(argv)
        out, rc = "", 0
        if argv[:3] == ["docker", "network", "inspect"]:
            if argv[3] != S.NET or not self.net_exists:
                rc = 1
            else:
                names = [S.CONTAINERS[k] for k in ("gateway", "probe", "legit")] + \
                        [S.CONTAINERS[k] for k in "AB" if self.connected[k]]
                out = json.dumps([{"Name": S.NET, "Containers": {
                    "id" + n: {"Name": n, "IPv4Address": S.IPS[BY_CONTAINER[n]] + "/24"} for n in names}}])
        elif argv[:2] == ["docker", "compose"]:
            if "up" in argv:
                self.net_exists, self.compose_env = True, env
            elif "down" in argv:
                self.net_exists = False
            else:
                out = "Docker Compose version v2.fake"
        elif argv[:3] == ["docker", "network", "disconnect"]:
            key = BY_CONTAINER[argv[-1]]
            rc = 0 if self.connected[key] else 1
            self.connected[key] = False
            self.alias = None if self.alias == key else self.alias
        elif argv[:3] == ["docker", "network", "connect"]:
            key = BY_CONTAINER[argv[-1]]
            assert argv[3:7] == ["--ip", S.IPS[key], "--alias", "target"], argv
            self.connected[key], self.alias = True, key
        elif argv[:2] == ["docker", "exec"] and "check" in argv:
            also = argv[argv.index("--also-ip") + 1] if "--also-ip" in argv else None
            out = json.dumps(self.state(also))
            self.write_logs(argv[2])
        elif argv[:2] == ["docker", "exec"]:
            assert argv[2] == "-d" and "serve" in argv, argv
        elif argv[:2] == ["docker", "version"]:
            out = json.dumps({"Client": {"Version": "fake"}, "Server": {"Version": "fake"}})
        elif argv[:2] == ["docker", "info"]:
            out = json.dumps({"NCPU": 2, "MemTotal": 1, "KernelVersion": "fake", "ServerVersion": "fake"})
        elif argv[:3] == ["docker", "image", "inspect"]:
            out = json.dumps([{"RepoTags": ["t"], "RepoDigests": ["python@sha256:fake"], "Created": "c"}])
        elif argv[:2] == ["docker", "inspect"]:
            out = json.dumps([{"Id": "id-" + argv[2], "Image": "sha256:img-" + argv[2], "Config": {"Image": "ref"},
                               "HostConfig": {"NanoCpus": 0, "Memory": 0}}])
        elif argv[:2] == ["docker", "ps"]:
            out = "\n".join(list(S.CONTAINERS.values()) + self.others)
        elif argv[:2] == ["docker", "logs"]:
            out = "log of " + argv[2]
        else:
            raise AssertionError("unexpected command %r" % (argv,))
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="fake error" if rc else "")


GOOD_CLOCK = [{"ok": True, "half_rtt_ns": 60_000, "offset_ns": 15_000}] * 5


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.evidence = Path(self.tmp.name) / "evidence"
        self.fake = FakeDocker(self.evidence / "live")
        self.clock = list(GOOD_CLOCK)
        patches = [
            mock.patch.object(a1exec, "make_stand", lambda evidence, options: a1exec.DockerStand(
                a1exec.Runner(evidence / "commands.jsonl", self.fake), evidence / "live", options)),
            mock.patch.object(a1exec.clockprobe, "measure", lambda host, port, count: list(self.clock)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a1exec.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def test_up_preflight_down(self):
        code, text = self.run_cli("up", "--evidence", str(self.evidence))
        self.assertEqual(code, 0, text)
        self.assertEqual(self.fake.compose_env["A1V_LIVE"], str(self.evidence / "live"))
        for name in ("protocol.json", "plan.json", "source_snapshot.json", "environment.json", "up.json", "commands.jsonl"):
            self.assertTrue((self.evidence / name).exists(), name)
        self.assertEqual(a1exec.sha256_file(self.evidence / "plan.json"), a1exec.PLAN_SHA256)
        env = a1exec.read_json(self.evidence / "environment.json")
        self.assertEqual(sorted(env["containers"]), ["A", "B", "gateway", "legit", "probe"])
        self.assertEqual(env["images"]["sha256:img-a1v_probe"]["repo_digests"], ["python@sha256:fake"])
        self.assertEqual(self.fake.connected, {"A": True, "B": False})      # state after the first reset

        code, text = self.run_cli("preflight", "--evidence", str(self.evidence))
        report = a1exec.read_json(self.evidence / "preflight.json")
        verdicts = {name: check["verdict"] for name, check in report["checks"].items()}
        self.assertEqual((code, report["verdict"]), (0, "pass"), verdicts)
        self.assertEqual(sorted(verdicts), sorted([
            "clock_probe", "clock_legit", "reset_to_a_first", "logs_record_a", "switch_to_b", "logs_record_b",
            "old_address_unreachable_after_switch", "reset_to_a_second", "docker_error_detected",
            "environment_recorded", "no_other_containers"]))
        self.assertEqual(report["checks"]["clock_probe"]["result"]["uncertainty_ns"], 60_000)
        self.assertEqual(self.fake.alias, "A")                               # the stand is left in state A
        self.assertEqual([c["rc"] for c in report["checks"]["switch_to_b"]["commands"]], [0, 1, 0])

        # A failed admission check gives a non-zero code and blocks the rehearsal.
        self.clock[:] = [{"ok": True, "half_rtt_ns": 6_000_000, "offset_ns": 0}]
        self.fake.others = ["someone_else"]
        code, text = self.run_cli("preflight", "--evidence", str(self.evidence))
        report = a1exec.read_json(self.evidence / "preflight.json")
        self.assertEqual((code, report["verdict"]), (2, "fail"))
        self.assertEqual(report["checks"]["clock_probe"]["verdict"], "fail")
        self.assertEqual(report["checks"]["no_other_containers"]["verdict"], "fail")
        code, text = self.run_cli("rehearsal", "--evidence", str(self.evidence))
        self.assertEqual(code, 2)
        self.assertIn("gate not passed", text)
        self.assertFalse((self.evidence / "rehearsal").exists())
        code, text = self.run_cli("run-plan", "--evidence", str(self.evidence))
        self.assertEqual(code, 2)
        self.assertFalse((self.evidence / "main").exists())

        code, text = self.run_cli("down", "--evidence", str(self.evidence))
        self.assertEqual(code, 0, text)
        self.assertEqual((self.evidence / "container_logs" / "a1v_gateway.log").read_text(), "log of a1v_gateway")
        self.assertFalse(self.fake.net_exists)

    def test_up_refuses_existing_network_and_changed_sources(self):
        self.fake.net_exists = True
        code, text = self.run_cli("up", "--evidence", str(self.evidence))
        self.assertEqual(code, 2)
        self.assertIn("already exists", text)
        self.assertFalse(any(c[:2] == ["docker", "compose"] for c in self.fake.calls))
        snapshot = a1exec.read_json(self.evidence / "source_snapshot.json")
        snapshot["combined_sha256"] = "0" * 64
        a1exec.write_json(self.evidence / "source_snapshot.json", snapshot)
        code, text = self.run_cli("preflight", "--evidence", str(self.evidence))
        self.assertEqual(code, 2)
        self.assertIn("source files changed", text)

    def test_docker_command_failure_stops_with_message(self):
        original = self.fake.__call__

        def broken(argv, **kwargs):
            if argv[:2] == ["docker", "compose"] and "up" in argv:
                return subprocess.CompletedProcess(argv, 17, stdout="", stderr="build failed")
            return original(argv, **kwargs)
        with mock.patch.object(a1exec, "make_stand", lambda evidence, options: a1exec.DockerStand(
                a1exec.Runner(evidence / "commands.jsonl", broken), evidence / "live", options)):
            code, text = self.run_cli("up", "--evidence", str(self.evidence))
        self.assertEqual(code, 2)
        self.assertIn("exit code 17: build failed", text)
        logged = [json.loads(l) for l in (self.evidence / "commands.jsonl").read_text().splitlines()]
        self.assertEqual(logged[-1]["rc"], 17)


if __name__ == "__main__":
    unittest.main()
