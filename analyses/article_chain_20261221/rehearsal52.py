"""Recount the pinned article 1 Docker rehearsal. Run: python rehearsal52.py ARCHIVE.zip

Controller records, plans, snapshots and full live logs are read without extraction.
Main-plan overlap is a schedule sensitivity calculation, not a measured result.
The SHA-256 pin fixes the input, not its provenance. No raw payload bytes were logged.
"""

import hashlib
import json
import sys
from collections import Counter
from decimal import Decimal
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile


SHA256 = "ed5d4bf7728bd3a08b48aeac3f934f97af497535d765440b06883561074d5fc4"
METHODS = ("cached_ip", "refresh_after_failure", "resolve_each_request", "gateway")
SECOND = 1_000_000_000
TOL = 5_000_000  # wall-clock alignment tolerance, never applied to a deadline


def check(ok, message):
    if not ok:
        raise ValueError(message)


def rows(z, path):
    return [json.loads(line, parse_float=Decimal) for line in z.read(path).splitlines()]


def topology(run, switch):
    names, ips = run["stand"]["containers"], run["stand"]["ips"]
    def expected(server):
        return {names[k]: ips[k] for k in ("probe", "legit", "gateway", server)}
    check(run["topology_before"] == expected("A"), "reset")
    check(run["topology_after"] == expected("B" if switch else "A"), "topology")
    event = run["intervention"]
    request = run["t0_mono_ns"] + 10 * SECOND
    begin, end = event["actual_start_mono_ns"], event["actual_end_mono_ns"]
    check(event["requested_mono_ns"] == request <= begin <= end, "intervention time")
    check(event["network_changed"] == switch, "switch marker")
    commands = event["commands"]
    calls = [(c["argv"][2], c["argv"][-1], c["rc"]) for c in commands]
    wanted = [("disconnect", names["A"], 0), ("disconnect", names["B"], 1),
              ("connect", names["B"], 0)] if switch else []
    check(calls == wanted, "network commands")
    if switch:
        check("is not connected" in commands[1]["stderr"], "B already detached")
        for c in commands:
            check(begin <= c["start_mono_ns"] <= c["end_mono_ns"] <= end, "command timing")
        # Published mutation times span the first through last Docker command.
        # The controller wrapper starts earlier and returns slightly later.
        return commands[0]["start_mono_ns"], commands[-1]["end_mono_ns"]
    return begin, end


def stream(z, run, role):
    rid, plan = run["run_id"], run["assignment"]
    prefix = f"live/{role}/rehearsal/{rid}/{role}"
    head, *slots, tail = rows(z, prefix + ".jsonl")
    resolutions = rows(z, prefix + "_resolver.jsonl")
    check(tail["status"] == "complete" and len(slots) == 60, "stream length")
    strategy = plan["strategy"] if role == "probe" else "gateway"
    phase = plan["probe_phase_s" if role == "probe" else "legitimate_phase_s"]
    ips = run["stand"]["ips"]
    dst = ips["gateway" if strategy == "gateway" else "A"]
    check(head["strategy"] == strategy and head["setup_ok"], "client")
    if strategy != "resolve_each_request":
        setup = resolutions.pop(0)
        check(setup["purpose"] == "setup" and setup["next_resolved_ip"] == dst, "setup")
    previous_end, refresh = 0, False
    for i, s in enumerate(slots):
        at = run["t0_mono_ns"] + int(phase * SECOND) + i * 500_000_000
        due = at + 800_000_000
        check((s["slot"], s["run_id"], s["role"]) == (i, rid, role), "slot identity")
        check((s["scheduled_mono_ns"], s["deadline_mono_ns"]) == (at, due), "grid")
        if at < previous_end:
            check(not s["admitted"] and not s["http_attempted"] and
                  s["outcome"] == "skipped_busy" and s["busy_until_mono_ns"] == previous_end,
                  "busy skip")
            continue
        start, previous_end = s["start_mono_ns"], s["end_mono_ns"]
        check(s["admitted"] and s["http_attempted"] and
              at <= s["decided_mono_ns"] <= at + 50_000_000 and
              s["decided_mono_ns"] <= start <= previous_end, "admission")
        if strategy == "resolve_each_request" or refresh:
            r = resolutions.pop(0)
            dst = r["next_resolved_ip"]
            check(r["slot"] == i and r["status"] == "ok" and
                  start <= r["start_mono_ns"] <= r["end_mono_ns"] <= previous_end,
                  "resolution")
        check(s["attempted_ip"] == dst, "destination")
        if previous_end < due:
            check(s["request_sent"] and s["http_status"] == 200 and
                  s["responder_instance"] in ("A", "B") and s["outcome"] == "ok", "success")
            refresh = False
        else:
            check(not s["request_sent"] and s["http_status"] is None and
                  s["deadline_stage"] == "connect" and s["outcome"] == "deadline_exceeded",
                  "timeout")
            refresh = strategy == "refresh_after_failure"
    check(not resolutions, "unused resolution")
    ready = run["t0_mono_ns"] - head["ready_mono_ns"]
    check(head["ready_in_time"] and ready == head["ready_before_t0_ns"], "client ready time")
    return slots, ready


def match(run, slots, targets, gateways):
    """Time-filter full server logs, including unpaired writes within the run."""
    lo = run["t0_mono_ns"]
    hi = lo + 30_800_000_000
    t, wall, u = run["clock_pair_start"]
    offset = wall - (t + u) // 2
    servers = [r for r in targets if lo <= r["t_recv_mono_ns"] < hi]
    proxy = [(int(g["ts"] * SECOND) - offset, g) for g in gateways]
    proxy = [(at, g) for at, g in proxy if lo <= at < hi]
    good = sorted((s for s in slots if s["outcome"] == "ok"), key=lambda s: s["start_mono_ns"])
    ips = run["stand"]["ips"]
    last = 0
    for s, r in zip(good, servers, strict=True):
        start, end = s["start_mono_ns"], s["end_mono_ns"]
        check(last + 2*TOL < start <= r["t_recv_mono_ns"] <= r["t_done_mono_ns"] <= end,
              "unique server interval")
        last = end
        check(r["status"] == 200 and r["path"] == "/resource" and not r["write_error"]
              and s["responder_instance"] == r["instance"], "response")
        event = run["intervention"]
        if not event["network_changed"] or end < event["actual_start_mono_ns"]:
            check(r["instance"] == "A", "expected original server")
        elif start >= event["actual_end_mono_ns"]:
            check(r["instance"] == "B", "expected replacement server")
        if s["attempted_ip"] == ips["gateway"]:
            at, g = proxy.pop(0)
            check(start - TOL <= at <= end + TOL and r["client_ip"] == ips["gateway"] and
                  g["backend"] == r["instance"] and g["path"] == r["path"] and
                  g["status"] == 200, "gateway response")
        else:
            check(s["attempted_ip"] == ips[r["instance"]] and
                  s["local_ip"] == r["client_ip"] and s["local_port"] == r["client_port"],
                  "direct socket")
    check(not proxy, "unmatched gateway")
    return len(servers)


def schedule_only(z, plan):
    """Translate the measured command interval to each matching planned clock."""
    check(hashlib.sha256(z.read("plan.json")).hexdigest() ==
          "ba9bc9181b681ee03763052e89003fc9dfe22b78bb6f28b34515aadc20f89f35", "frozen plan")
    check(hashlib.sha256(z.read("protocol.json")).hexdigest() ==
          "5e5bdad997762d5d52ceb054f56f9a2c280d4aca2187ce7e26ace73d031427e1", "frozen protocol")
    main = json.loads(z.read("plan.json"), parse_float=Decimal)
    check(len({r["run_id"] for r in main}) == len(main) == 240 and
          not {r["run_id"] for r in main}.intersection(r["run_id"] for r in plan),
          "plan overlap")
    check(Counter((r["block"], r["strategy"], r["mode"]) for r in main) ==
          Counter((b, m, c) for b in range(1, 31) for m in METHODS
                  for c in ("static", "switch")), "missing main cells")
    spans = {}
    for row in plan:
        if row["mode"] == "switch":
            run = json.loads(z.read(f"rehearsal/runs/{row['run_id']}/run.json"))
            base = run["t0_mono_ns"] + 10 * SECOND
            start, end = topology(run, True)
            spans[row["strategy"]] = start - base, end - base
    counts = Counter()
    blocks = set()
    for row in main:
        if row["mode"] != "switch":
            continue
        check(row["actual_network_switch"] and row["reference_event_s"] == 10, "main timing")
        start, end = spans[row["strategy"]]
        delays = [row[k] * SECOND for k in ("probe_phase_s", "legitimate_phase_s")]
        check(all(0 <= d < SECOND // 2 for d in delays), "phase outside period")
        hits = sum(start <= d < end for d in delays)
        if hits:
            counts[row["strategy"]] += 1
            blocks.add(row["block"])
    return {"by_strategy_out_of_30": dict(counts), "blocks_out_of_30": len(blocks),
            "with_slot_inside_out_of_120": sum(counts.values()), "executed_from_plan_in_zip": 0}


def recount(z):
    plan = json.loads(z.read("rehearsal/plan.json"), parse_float=Decimal)
    check(len(plan) == 8 and {(p["strategy"], p["mode"]) for p in plan} ==
          {(m, c) for m in METHODS for c in ("static", "switch")}, "paired plan")
    targets = sorted(rows(z, "live/target_a/target_A.jsonl") + rows(z, "live/target_b/target_B.jsonl"),
                     key=lambda r: r["t_recv_mono_ns"])
    gateways = rows(z, "live/gateway/gateway.jsonl")
    results, overruns, first_gaps = {}, [], []
    check({n for n in z.namelist() if n.endswith("/run.json")} ==
          {f"rehearsal/runs/{r['run_id']}/run.json" for r in plan}, "rehearsal roster")
    ready, delays, replacements = [], [], set()
    totals = Counter()
    for p in plan:
        run = json.loads(z.read(f"rehearsal/runs/{p['run_id']}/run.json"), parse_float=Decimal)
        check(run["assignment"] == p and run["status"] == "executed", "assignment")
        switched = p["mode"] == "switch"
        begin, end = topology(run, switched)
        (probe, a), (legit, b) = (stream(z, run, role) for role in ("probe", "legit"))
        ready.extend((a, b))
        event = run["intervention"]
        delays.append(event["actual_start_mono_ns"] - event["requested_mono_ns"])
        # Inspect actual interface membership too. The replacement is initially
        # detached, so no within-run MAC comparison is possible for it.
        for stage in ("before", "after"):
            path = f"rehearsal/runs/{p['run_id']}/network_{stage}.json"
            network, = json.loads(z.read(path))
            endpoints = list(network["Containers"].values())
            actual = {e["Name"]: e["IPv4Address"].split("/")[0] for e in endpoints}
            check(len(actual) == len(endpoints) and actual == run["topology_" + stage],
                  "network snapshot disagrees with controller")
            if switched and stage == "after":
                addr, = (e["MacAddress"] for e in endpoints if e["Name"] == run["stand"]["containers"]["B"])
                check(bool(addr), "missing replacement interface")
                replacements.add(addr)
        both = probe + legit
        totals["server_matches"] += match(run, both, targets, gateways)
        totals["gateway_matches"] += sum(s["outcome"] == "ok" and
                                         s["attempted_ip"] == run["stand"]["ips"]["gateway"]
                                         for s in both)
        totals["scheduled"] += len(both)
        totals["legit_ok"] += sum(s["outcome"] == "ok" for s in legit)
        totals["legit_scheduled"] += len(legit)
        totals["pre_ok"] += sum(s["outcome"] == "ok" for s in probe[:20] + legit[:20])
        post = probe[20:]
        counts = Counter(s["outcome"] for s in post)
        overruns.extend(s["end_mono_ns"] - s["deadline_mono_ns"] for s in both
                        if s["outcome"] == "deadline_exceeded")
        item = {"probe_post_40": dict(counts),
                "legit_ok_post_40": sum(s["outcome"] == "ok" for s in legit[20:])}
        if switched:
            first_gaps.append(min(probe[20]["scheduled_mono_ns"], legit[20]["scheduled_mono_ns"]) - end)
            totals["attempts_overlapping_switch"] += sum(
                s["admitted"] and s["start_mono_ns"] < end and s["end_mono_ns"] > begin
                for s in both)
            item["switch_commands_ns"] = end - begin
            if counts["ok"] < len(post):
                fail = next(i for i, s in enumerate(post) if s["outcome"] != "ok")
                recovered = next((s["end_mono_ns"] for s in post[fail:] if s["outcome"] == "ok"), None)
                item["recovery_from_last_command_ns_or_censored"] = recovered - end if recovered else None
                if recovered:
                    item["recovery_from_wrapper_ns"] = recovered - run["intervention"]["actual_end_mono_ns"]
        results.setdefault(p["strategy"], {})[p["mode"]] = item
    def loss_change(m):
        return (results[m]["static"]["probe_post_40"].get("ok", 0) -
                results[m]["switch"]["probe_post_40"].get("ok", 0))
    return {"archive_sha256": SHA256, "scope": "Docker rehearsal, one block, resource access only",
            "runs": results, "totals": dict(totals), "connect_timeouts": len(overruns),
            "min_ready_before_t0_ns": min(ready), "max_intervention_start_delay_ns": max(delays),
            "distinct_replacement_macs_after_switch": len(replacements),
            "max_timeout_overrun_ns": max(overruns), "min_gap_to_next_slot_ns": min(first_gaps),
            "loss_contrast": f"{loss_change('cached_ip') - loss_change('refresh_after_failure')}/40",
            "schedule_sensitivity_only": schedule_only(z, plan)}


def report(path):
    with Path(path).open("rb") as f:
        data = f.read(1_000_000)
    check(len(data) < 1_000_000 and hashlib.sha256(data).hexdigest() == SHA256, "unexpected ZIP")
    with ZipFile(BytesIO(data)) as z:
        return recount(z)


if __name__ == "__main__":
    print(json.dumps(report(sys.argv[1]), indent=2))
