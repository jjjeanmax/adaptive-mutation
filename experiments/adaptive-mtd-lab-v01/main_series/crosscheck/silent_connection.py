"""Check written by the independent reviewer of the executor:
(a) one silent connection (handshake done, request never sent) must not block the single-threaded target for ever;
(b) an interruption inside a run leaves a consistent manifest, run record and checksum list."""
import sys, json, socket, tempfile, threading, time, importlib.util, urllib.request
from pathlib import Path
sys.dont_write_bytecode = True
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]


def load_app():
    path = ART / "executor" / "stand" / "target" / "app.py"
    spec = importlib.util.spec_from_file_location("a1v_target_app", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def probe(wait_s):
    app = load_app()
    with tempfile.TemporaryDirectory() as tmp:
        server = app.make_server("A", "resource-A", str(Path(tmp) / "t.jsonl"), "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        port = server.server_address[1]
        silent = socket.create_connection(("127.0.0.1", port))      # handshake done, request never sent
        time.sleep(0.2)
        start = time.monotonic()
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/resource" % port, timeout=wait_s) as r:
                instance = json.loads(r.read())["instance"]
            out = "served after %.2f s: %s" % (time.monotonic() - start, instance)
        except Exception as exc:
            out = "NOT served within %.1f s (%s)" % (wait_s, type(exc).__name__)
        silent.close()
        time.sleep(0.3)
        server.shutdown()
        server.server_close()
        return out


print("limit for a silent connection, s:", load_app().SILENT_CONNECTION_TIMEOUT_S)
print("target with one silent connection, next request:", probe(8.0))

import support, a1exec  # noqa: E402


class Interrupted(support.LocalStand):
    calls = 0

    def topology(self):
        Interrupted.calls += 1
        if Interrupted.calls == 2:
            raise KeyboardInterrupt()
        return super().topology()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    stand = Interrupted(root, support.SHORT_OPTIONS)
    rows = [{"run_order": i + 1, "block": 1, "run_id": "local-%s-%s" % p, "strategy": p[0], "mode": p[1],
             "probe_phase_s": 0.03, "legitimate_phase_s": 0.07}
            for i, p in enumerate([("gateway", "static"), ("cached_ip", "static")])]
    try:
        a1exec.run_series(stand, root, "selftest", rows, dict(a1exec.load_frozen()), support.SHORT_OPTIONS,
                          timing=support.SHORT_TIMING)
        print("returned normally")
    except BaseException as exc:
        print("run_series raised:", type(exc).__name__)
    finally:
        stand.close()
    s = root / "selftest"
    man = json.loads((s / "manifest.json").read_text(encoding="utf-8"))
    run = json.loads((s / "runs" / rows[0]["run_id"] / "run.json").read_text(encoding="utf-8"))
    print("after interruption: counts", man["counts"], "| run.json:", run["status"], run["reason"],
          "| SHA256SUMS:", (s / "SHA256SUMS.json").exists(),
          "| verify:", a1exec.verify_series(s, allow_test_hooks=True)["verdict"])
