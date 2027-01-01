"""Check written by the independent reviewer of the executor: the hardened verify (patch 02) on a Docker-shaped synthetic rehearsal series
and on genuine client logs of the loopback stand."""
import sys, os, json, tempfile, copy
from pathlib import Path
sys.dont_write_bytecode = True
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]
import support, a1exec, metrics
HERE = Path(__file__).resolve().parent
MS = 1_000_000
DS = a1exec.DockerStand
STAND = {"kind": "docker", "network": DS.NET, "containers": DS.CONTAINERS, "ips": DS.IPS,
         "gateway_source_ips": [DS.IPS["gateway"]], "target_name": "target", "gateway_name": "gateway", "port": 8080}
IP = DS.IPS

def rj(p): return json.loads(p.read_text(encoding="utf-8"))
def wj(p, o): a1exec.write_json(p, o)
def rl(p): return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
def wl(p, rows):
    with open(p, "w", encoding="utf-8", newline="\n") as h:
        for r in rows: h.write(json.dumps(r, sort_keys=True) + "\n")

def inspect(instance, gen):
    names = {k: DS.CONTAINERS[k] for k in ("gateway", "probe", "legit", instance)}
    return [{"Name": DS.NET, "Containers": {
        "id-" + k: {"Name": n, "EndpointID": "ep-%s-%s" % (k, gen if k in ("A", "B") else 0),
                    "MacAddress": "02:42:ac:1c:64:%02x" % int(IP[k].split(".")[-1]),
                    "IPv4Address": IP[k] + "/24", "IPv6Address": ""} for k, n in names.items()}}]

def upgrade(series):
    """Turn the synthetic selftest series of tests/support.py into a Docker-shaped rehearsal series."""
    ser = rj(series / "series.json"); ser.update(kind="rehearsal", stand=STAND); wj(series / "series.json", ser)
    man = rj(series / "manifest.json"); man["kind"] = "rehearsal"; wj(series / "manifest.json", man)
    timing = ser["timing"]
    first = timing["intervention_ns"] // timing["interval_ns"]
    for index, row in enumerate(man["assignments"]):
        rd = series / "runs" / row["run_id"]
        run = rj(rd / "run.json")
        t0, switch = run["t0_mono_ns"], row["mode"] == "switch"
        base = t0 - 9000 * MS
        def cmd(argv, i, rc, origin):
            return {"argv": argv, "start_mono_ns": origin + i * 50 * MS, "end_mono_ns": origin + (i + 1) * 50 * MS,
                    "start_wall_ns": 0, "rc": rc, "timed_out": False, "os_error": None, "stderr": "",
                    "error_tolerated_by_design": rc != 0}
        ok_state = {"resolved": {"ip": IP["A"], "status": "ok", "error": None},
                    "direct": {"outcome": "ok", "responder_instance": "A"},
                    "gateway": {"outcome": "ok", "responder_instance": "A"}}
        run["stand"] = STAND
        run["reset"] = {"commands": [cmd(a, i, rc, base) for i, (a, rc) in
                                     enumerate(zip(a1exec.expected_commands(STAND, "reset"), (1, 0, 0)))],
                        "state": {"expected_instance": "A", "attempts": 1, "ok": True,
                                  "last": {"probe": ok_state, "legit": ok_state}}}
        run["cooldown"] = {"start_mono_ns": t0 - 6100 * MS, "end_mono_ns": t0 - 4100 * MS}
        topo = lambda inst: {DS.CONTAINERS[k]: IP[k] for k in ("gateway", "probe", "legit", inst)}
        run["topology_before"], run["topology_after"] = topo("A"), topo("B" if switch else "A")
        wj(rd / "network_before.json", inspect("A", index)); wj(rd / "network_after.json", inspect("B" if switch else "A", index))
        run["clients"] = {r: {"argv": [], "launched_mono_ns": t0 - 4000 * MS, "rc": 0} for r in ("probe", "legit")}
        if switch:
            req = run["intervention"]["requested_mono_ns"]
            run["intervention"]["commands"] = [cmd(a, i, rc, req + MS) for i, (a, rc) in
                                               enumerate(zip(a1exec.expected_commands(STAND, "switch"), (0, 1, 0)))]
        run["log_slices"] = {n: {"lines": len(rl(rd / (n + ".slice.jsonl")))} for n in ("gateway", "target_A", "target_B")}
        wj(rd / "run.json", run)
        for role in ("probe", "legit"):
            strategy = row["strategy"] if role == "probe" else "gateway"
            rows = rl(rd / (role + ".jsonl"))
            header, footer = rows[0], rows[-1]
            setup_name, setup_ip = {"cached_ip": ("target", IP["A"]), "refresh_after_failure": ("target", IP["A"]),
                                    "gateway": ("gateway", IP["gateway"])}.get(strategy, (None, None))
            header["setup_resolutions"] = ([{"name": setup_name, "status": "ok", "next_resolved_ip": setup_ip,
                                             "purpose": "setup", "type": "resolution"}] if setup_name else [])
            header["saved_ip_at_start"] = setup_ip
            footer["abandoned_resolutions"] = 0
            saved, flag, res = setup_ip, False, [dict(header["setup_resolutions"][0], run_id=row["run_id"], role=role)] if setup_name else []
            for s in rows[1:-1]:
                if not s["admitted"]:
                    continue
                now_ip = IP["B"] if switch and s["slot"] >= first else IP["A"]
                want = strategy == "resolve_each_request" or (strategy == "refresh_after_failure" and flag)
                ip = saved
                if want:
                    ip = now_ip
                    s.update(resolved_this_action=True, resolution_status="ok", resolved_ip=ip, resolution_ms=1.0)
                    if strategy == "refresh_after_failure":
                        saved, flag = ip, False
                s["attempted_ip"] = ip
                if want:
                    res.append({"type": "resolution", "purpose": "x", "slot": s["slot"], "status": "ok",
                                "next_resolved_ip": ip, "actual_attempted_ip": ip, "duration_ms": 1.0})
                if strategy == "refresh_after_failure" and s["outcome"] != "ok":
                    flag = True
            wl(rd / (role + ".jsonl"), rows); wl(rd / (role + "_resolver.jsonl"), res)
    return series

def case(name, mutate, expect, needle=""):
    with tempfile.TemporaryDirectory() as tmp:
        series = upgrade(support.synth_series(Path(tmp), blocks=1))
        mutate(series)
        a1exec.write_sums(series)
        rep = a1exec.verify_series(series)
        text = " | ".join(rep["problems"])
        good = rep["verdict"] == expect and needle in text
        print("%-4s %-66s verdict=%-5s problems=%d warnings=%d %s" % (
            "OK" if good else "BAD", name, rep["verdict"], len(rep["problems"]), len(rep["warnings"]),
            rep["problems"][:1] if rep["problems"] else rep["warnings"][:1]))
        return good, rep

R = "synth-b001-"
def edit_run(run_id, fn):
    def m(s):
        p = s / "runs" / (R + run_id) / "run.json"; run = rj(p); fn(run); wj(p, run)
    return m
def edit_slots(run_id, role, fn, also=None):
    def m(s):
        p = s / "runs" / (R + run_id) / (role + ".jsonl"); rows = rl(p)
        for r in rows:
            if r.get("type") == "slot": fn(r)
        wl(p, rows)
        if also: also(s / "runs" / (R + run_id))
    return m

results = []
results.append(case("0 clean Docker-shaped rehearsal series", lambda s: None, "pass")[0])
results.append(case("1 run.json without the reset block", edit_run("cached_ip-switch", lambda r: r.pop("reset")), "fail", "reset commands differ")[0])
results.append(case("1b state check of legit recorded as B", edit_run("gateway-static", lambda r: r["reset"]["state"]["last"]["legit"]["direct"].update(responder_instance="B")), "fail", "is not state A")[0])
results.append(case("1c cooldown 1.9 s", edit_run("gateway-static", lambda r: r["cooldown"].update(end_mono_ns=r["cooldown"]["start_mono_ns"] + 1900 * MS)), "fail", "cooldown")[0])
results.append(case("1d topology before contains B", edit_run("gateway-static", lambda r: r["topology_before"].update({"a1v_internal_b": "172.28.100.12"})), "fail", "topology before")[0])
results.append(case("1e legit client exit code 3", edit_run("gateway-static", lambda r: r["clients"]["legit"].update(rc=3)), "fail", "legit client")[0])
results.append(case("1f switch without the connect command", edit_run("gateway-switch", lambda r: r["intervention"]["commands"][2].update(argv=["docker", "network", "inspect", "x"])), "fail", "switch commands differ")[0])
def static_b(s):
    rd = s / "runs" / (R + "cached_ip-static"); rows = rl(rd / "probe.jsonl"); moved = []
    for r in rows:
        if r.get("type") == "slot" and r.get("outcome") == "ok" and r["slot"] >= 30:
            r["responder_instance"] = "B"; moved.append(r["local_port"])
    wl(rd / "probe.jsonl", rows)
    a = rl(rd / "target_A.slice.jsonl"); b = rl(rd / "target_B.slice.jsonl")
    for r in list(a):
        if r["client_port"] in moved: a.remove(r); r["instance"] = "B"; b.append(r)
    wl(rd / "target_A.slice.jsonl", a); wl(rd / "target_B.slice.jsonl", b)
    run = rj(rd / "run.json"); run["log_slices"]["target_A"]["lines"] = len(a); run["log_slices"]["target_B"]["lines"] = len(b); wj(rd / "run.json", run)
results.append(case("2 static run, B answers 30 slots", static_b, "fail", "instance B in a static run")[0])
def a_after(s):
    rd = s / "runs" / (R + "resolve_each_request-switch"); rows = rl(rd / "probe.jsonl"); moved = []
    for r in rows:
        if r.get("type") == "slot" and r.get("outcome") == "ok" and r["slot"] >= 50:
            r["responder_instance"] = "A"; moved.append(r["local_port"])
    wl(rd / "probe.jsonl", rows)
    a = rl(rd / "target_A.slice.jsonl"); b = rl(rd / "target_B.slice.jsonl")
    for r in list(b):
        if r["client_port"] in moved and r["client_ip"] == support.PROBE_IP: b.remove(r); r["instance"] = "A"; a.append(r)
    wl(rd / "target_A.slice.jsonl", a); wl(rd / "target_B.slice.jsonl", b)
    run = rj(rd / "run.json"); run["log_slices"]["target_A"]["lines"] = len(a); run["log_slices"]["target_B"]["lines"] = len(b); wj(rd / "run.json", run)
results.append(case("3 switch run, A answers slots 50..59", a_after, "fail", "instance A after the switch")[0])
def late(r):
    i = r["intervention"]
    for c in i["commands"]: c["start_mono_ns"] += 6000 * MS; c["end_mono_ns"] += 6000 * MS
    i["actual_start_mono_ns"] += 6000 * MS; i["actual_end_mono_ns"] += 6000 * MS
good, rep = case("4 switch 6 s late (still B answers in 10..16 s -> responder check)", edit_run("cached_ip-switch", late), "fail", "before the switch started")
results.append(good)
def same_t0(s):
    man = rj(s / "manifest.json"); man["assignments"][1]["t0_mono_ns"] = man["assignments"][0]["t0_mono_ns"] + 1; wj(s / "manifest.json", man)
results.append(case("5 second run starts 1 ns after the first", same_t0, "fail", "does not start after the end")[0])
results.append(case("6 cached_ip stream resolved the name in every action", edit_slots("cached_ip-static", "probe", lambda r: r.update(resolved_this_action=True, resolution_status="ok", resolved_ip=IP["A"]) if r["admitted"] else None), "fail", "forbidden")[0])
results.append(case("7 resolve_each attempted 203.0.113.77 (resolved so)", edit_slots("resolve_each_request-switch", "probe", lambda r: r.update(attempted_ip="203.0.113.77", resolved_ip="203.0.113.77") if r["outcome"] == "connect_error" else None), "fail", "does not belong to the stand")[0])
results.append(case("7b cached attempted an address it did not save", edit_slots("cached_ip-switch", "probe", lambda r: r.update(attempted_ip=IP["B"]) if r["slot"] == 5 else None), "fail", "the strategy gives")[0])
def no_refresh(r):
    if r.get("resolved_this_action"): r.update(resolved_this_action=False, resolution_status=None, resolved_ip=None)
results.append(case("8 refresh stream never resolved after its failure", edit_slots("refresh_after_failure-switch", "probe", no_refresh), "fail", "required")[0])
def endpoint(s):
    p = s / "runs" / (R + "gateway-static") / "network_after.json"; raw = rj(p)
    raw[0]["Containers"]["id-A"]["EndpointID"] = "ep-other"; wj(p, raw)
results.append(case("9 static run: endpoint of A replaced during the run", endpoint, "fail", "endpoint of a1v_internal_a changed")[0])
def extra(s):
    rd = s / "runs" / (R + "cached_ip-static"); a = rl(rd / "target_A.slice.jsonl")
    a.append(dict(a[0], client_ip=IP["probe"], client_port=1)); wl(rd / "target_A.slice.jsonl", a)
    run = rj(rd / "run.json"); run["log_slices"]["target_A"]["lines"] = len(a); wj(rd / "run.json", run)
results.append(case("10 receiver record from the probe address with no slot record", extra, "fail", "no slot record has")[0])
def slice_count(s):
    rd = s / "runs" / (R + "cached_ip-static"); a = rl(rd / "gateway.slice.jsonl"); a.append(dict(a[0], status=503)); wl(rd / "gateway.slice.jsonl", a)
results.append(case("11 gateway slice has one line more than run.json records", slice_count, "fail", "slice has")[0])
print("synthetic cases as expected: %d of %d" % (sum(results), len(results)))

# Genuine client logs of the loopback stand through the same replay (must give no problem).
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    stand = support.LocalStand(root, support.SHORT_OPTIONS)
    frozen = dict(a1exec.load_frozen())
    pairs = [(s, m) for s in a1exec.read_json(ART.parents[2] / "experiments/adaptive-mtd-lab-v01/ARTICLE1_FINAL_PROTOCOL.json")["strategies"] for m in ("static", "switch")]
    rows = [{"run_order": i + 1, "block": 1, "run_id": "local-%s-%s" % p, "strategy": p[0], "mode": p[1],
             "probe_phase_s": 0.03, "legitimate_phase_s": 0.07} for i, p in enumerate(pairs)]
    try:
        man = a1exec.run_series(stand, root, "selftest", rows, frozen, support.SHORT_OPTIONS, timing=support.SHORT_TIMING)
    finally:
        stand.close()
    series = root / "selftest"
    tol = 40 * MS if os.name == "nt" else 5 * MS
    rep = a1exec.verify_series(series, tolerance_ns=tol, allow_test_hooks=True)
    print("loopback series:", man["counts"], "verify:", rep["verdict"], rep["problems"][:2])
    desc = stand.describe()
    total = 0
    for row in man["assignments"]:
        rd = series / "runs" / row["run_id"]; run = rj(rd / "run.json"); found = []
        streams = {}
        for role in ("probe", "legit"):
            strategy = row["strategy"] if role == "probe" else "gateway"
            st = a1exec.check_client_log(rd / (role + ".jsonl"), role=role, run_id=row["run_id"], strategy=strategy,
                                         t0_ns=run["t0_mono_ns"], phase_s=row["probe_phase_s" if role == "probe" else "legitimate_phase_s"],
                                         timing=support.SHORT_TIMING, allow_test_hooks=True)
            streams[role] = st
            found += st["problems"] + a1exec.check_strategy(st, rl(rd / (role + "_resolver.jsonl")), strategy, desc, role)
        target = [dict(r, _file=n) for n in ("target_A", "target_B") for r in rl(rd / (n + ".slice.jsonl"))]
        found += a1exec.check_responders(streams, target, row, run["intervention"], {"ips": {}}, tol)
        res = sum(s.get("resolved_this_action", False) for s in streams["probe"]["slots"])
        outs = {}
        for s in streams["probe"]["slots"]: outs[s["outcome"]] = outs.get(s["outcome"], 0) + 1
        print("  %-36s strategy/responder problems=%d  probe resolutions=%d outcomes=%s %s" % (row["run_id"], len(found), res, outs, found[:2]))
        total += len(found)
    print("genuine loopback logs: %d problems in %d runs" % (total, len(rows)))
