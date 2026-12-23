"""Check written by the independent reviewer of the executor: the old-address count of patch 04 on a synthetic series with a known answer, by my own code."""
import sys, json, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]
import support, a1exec, metrics
with tempfile.TemporaryDirectory() as tmp:
    series = support.synth_series(Path(tmp), blocks=3)
    res = metrics.analyse(series)
    bad = 0
    for run_id, m in res["runs"].items():
        rd = series / "runs" / run_id
        run = json.loads((rd / "run.json").read_text(encoding="utf-8"))
        cmds = run["intervention"]["commands"]
        s0 = cmds[0]["start_mono_ns"] if cmds else run["intervention"]["actual_start_mono_ns"]
        s1 = cmds[-1]["end_mono_ns"] if cmds else s0
        slots = [json.loads(l) for l in (rd / "probe.jsonl").read_text(encoding="utf-8").splitlines()]
        slots = [r for r in slots if r.get("type") == "slot" and r["admitted"]]
        pre = [r["attempted_ip"] for r in slots if r["end_mono_ns"] < s0]
        mine = [r for r in slots if r["start_mono_ns"] > s1 and r["attempted_ip"] == pre[-1]]
        own = {"address": pre[-1], "attempted": len(mine), "ok": sum(r["outcome"] == "ok" for r in mine),
               "not_ok": sum(r["outcome"] != "ok" for r in mine)}
        bad += own != m["probe"]["old_address_after_reference"]
    c = res["conditions"]
    print("runs compared: %d, differences: %d" % (len(res["runs"]), bad))
    for k in ("cached_ip/static", "cached_ip/switch", "refresh_after_failure/switch"):
        print(" ", k, c[k]["probe"]["old_address_after_reference"], "n_ok", c[k]["probe"]["n_ok"], "/", c[k]["probe"]["planned_slots"])
    print("C mean:", res["bootstrap"]["quantities"]["C"]["mean"], res["bootstrap"]["quantities"]["C"]["ci95"])
    md = metrics.to_markdown(res)
    print("markdown has the new table:", "Обращения по прежнему адресу" in md)
