"""Check written by the independent reviewer of the executor: an exception that is neither TechnicalFailure nor StopError inside execute_run."""
import sys, json, tempfile, traceback
from pathlib import Path
sys.dont_write_bytecode = True
import os
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]
import support, a1exec, metrics
HERE = Path(__file__).resolve().parent

class BadInspect(support.LocalStand):
    calls = 0
    def topology(self):
        BadInspect.calls += 1
        if BadInspect.calls == 2:                 # the inspect after the first run prints something that is not JSON
            return json.loads("WARNING: daemon busy\n[]")   # what DockerStand.topology would do: json.loads(stdout)
        return super().topology()

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    stand = BadInspect(root, support.SHORT_OPTIONS)
    frozen = dict(a1exec.load_frozen())
    rows = [{"run_order": i + 1, "block": 1, "run_id": "local-%s-%s" % p, "strategy": p[0], "mode": p[1],
             "probe_phase_s": 0.03, "legitimate_phase_s": 0.07}
            for i, p in enumerate([("gateway", "static"), ("cached_ip", "static")])]
    try:
        a1exec.run_series(stand, root, "selftest", rows, frozen, support.SHORT_OPTIONS, timing=support.SHORT_TIMING)
        print("run_series returned normally")
    except Exception as exc:
        print("run_series raised:", type(exc).__name__, str(exc)[:80])
    finally:
        stand.close()
    series = root / "selftest"
    man = json.loads((series / "manifest.json").read_text(encoding="utf-8"))
    print("manifest counts:", man["counts"], "statuses:", [r["status"] for r in man["assignments"]])
    run = json.loads((series / "runs" / rows[0]["run_id"] / "run.json").read_text(encoding="utf-8"))
    print("run.json status:", run["status"], "reason:", run["reason"])
    print("SHA256SUMS.json exists:", (series / "SHA256SUMS.json").exists())
    rep = a1exec.verify_series(series, allow_test_hooks=True)
    print("verify verdict:", rep["verdict"], rep["problems"][:1])
    print("files of the crashed run:", sorted(p.name for p in (series / "runs" / rows[0]["run_id"]).iterdir()))
