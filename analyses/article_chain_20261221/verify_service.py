"""Recount articles 4 and 5 from two pinned Git blobs, offline, using Python 3.10+.

Run with --verify to check service.json, --write to create it, or no arguments
to print the results. Both specified commits must exist in the local repository.
Only evaluation and primary episodes enter the denominators. No code from the
archives is executed and no archive member is extracted to disk.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
from collections import Counter
from decimal import Decimal
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
PINS = {
    "article4": {
        "commit": "4a16641f3692aac334e612da0b4552c394bad690",
        "path": "experiments/article4-service-constraints-lab-v04/r08/evidence.zip",
        "blob": "fae6cd397af1738acd31ab4fa0b018f260dc8293",
        "sha256": "8a79f4d74e5be170228689f0106c81ec15132f090e11a052f4de90833570f8e1",
    },
    "article5": {
        "commit": "b27419bbfd5db4dde9beccbf1768f16b781b1635",
        "path": "experiments/article5-evidence-integration-v01/outcomes/retained_series1_evidence.zip",
        "blob": "966c491339d1f00debc9b46574ad2fb0b3cce03e",
        "sha256": "94cf1ceb8682e9b0f6ba75c60fd35ffef3ea0d1bc2ded54ff009eee7abccb01a",
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def archive(pin):
    ref = pin["commit"] + ":" + pin["path"]
    data = subprocess.check_output(
        ["git", "--no-replace-objects", "cat-file", "blob", ref],
        cwd=HERE, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
    )
    git_blob = b"blob %d\0" % len(data) + data
    require(hashlib.sha1(git_blob).hexdigest() == pin["blob"], ref)
    require(hashlib.sha256(data).hexdigest() == pin["sha256"], ref)
    return ZipFile(io.BytesIO(data))


def measured(x):
    """Rebuild the four service values from the operation and timing records."""
    name = x["id"]
    ops = x["operations"]
    require(x["planned_operations"] == len(ops) == 200 and x["spent_errors"] == 0, name)
    successes = {op["request_id"] for op in ops
                 if op["status"] == 200 and op["end_ns"] <= op["deadline_ns"]}
    server = [e["request_id"] for e in x["server"]["events"]
              if e["event"] == "response_sent" and e["role"] == "legitimate"
              and e["path"] == "/document" and e["status"] == 200]
    require(sorted(successes) == sorted(server) and len(server) == x["successful_operations"], name)
    times = sorted(op["end_ns"] - op["scheduled_ns"] for op in ops if op["request_id"] in successes)
    p95 = Decimal(times[(95 * len(times) + 99) // 100 - 1]) / 10**6
    ready = 0 if x["action"] == "a0" else (
        x["readiness"]["ready_ns"] - x["mutation"]["mutation_start_ns"])
    require(x["readiness"]["success"] and ready >= 0, name)
    # CPU is the archived sampled peak, not a reconstruction of host-wide load.
    values = [len(ops) - len(server), p95, x["raw_cpu_peak"], Decimal(ready) / 10**9]
    require(values == x["X"], name)
    return values, len(server), ready


def forecast_tables(z):
    source = "source_snapshot/experiments/article4-service-constraints-lab-v04/r08/source_forecast.json"
    previous = json.loads(z.read(source), parse_float=Decimal)
    tables = {"U_src": previous["forecasts"]}
    for cycle in (1, 2):
        table = json.loads(z.read(f"data/cycle{cycle:02}/forecasts.json"), parse_float=Decimal)
        require(table["context"] == previous["forecast_context"], "Forecast contexts differ")
        tables[f"U{cycle}"] = table["by_load"]["reference"]
    return previous["forecast_context"], tables


def service(z, cycle, stage="evaluation"):
    context, tables = forecast_tables(z)
    prefix = f"data/cycle{cycle:02}/{stage}/episode-"
    files = [f"{prefix}{i:03}.json.gz" for i in range(72 if stage == "evaluation" else 18)]
    require(sorted(n for n in z.namelist() if n.startswith(prefix)) == files, prefix)
    counts = Counter(episodes=0, planned=0, successful=0, above_forecast=0, above_limits=0)
    strata = {"without_delay": Counter(episodes=0, above_forecast=0),
              "delay_400ms": Counter(episodes=0, above_forecast=0)}
    by_policy = {}
    breaches = []
    rescored = {key: [] for key in tables}
    for file in files:
        x = json.loads(gzip.decompress(z.read(file)), parse_float=Decimal)
        require(x["spec"]["cycle"] == cycle and x["forecast_version_id"] == f"U{cycle}", file)
        require(x["context_match"] and x["context_expected"] == context, file)
        require(x["forecast"] == tables[f"U{cycle}"][x["action"]], file)
        require(x["forecast_check_comparable"] and len(x["forecast"]) == len(x["limits"]) == 4, file)
        values, good, ready = measured(x)
        for key, table in tables.items():
            bounds = table[x["action"]]
            require(len(bounds) == 4, file)
            if any(a > b for a, b in zip(values, bounds)):
                rescored[key].append(x["id"])
        upper = [a > b for a, b in zip(values, x["forecast"])]
        limits = [a > b for a, b in zip(values, x["limits"])]
        require(upper == x["forecast_exceedance_components"], file)
        require(limits == x["quality_violation_components"], file)
        delay = x["disturbance"]["applied_delay_s"]
        require(delay in (0, Decimal("0.4")), file)
        stratum = strata["delay_400ms" if delay else "without_delay"]
        stratum.update(episodes=1, above_forecast=int(any(upper)))
        policy = by_policy.setdefault(x["spec"]["policy"], Counter())
        for result in (counts, policy):
            result.update(episodes=1, planned=x["planned_operations"], successful=good,
                          above_forecast=int(any(upper)), above_limits=int(any(limits)))
        if any(upper):
            breaches.append({"member": file, "action": x["action"], "policy": x["spec"]["policy"],
                             "components": [k for k, v in zip(
                                 ("errors", "p95", "sampled_cpu", "readiness"), upper) if v],
                             "ready_ns": ready, "forecast_ready_ns": int(x["forecast"][3] * 10**9)})
    return {**counts, "by_applied_delay": strata, "by_policy": by_policy, "breaches": breaches,
            "retrospective_exceedance_ids_by_table": rescored}


def invalidated(x):
    """Check the four disqualifying events specific to the six fixed test conditions."""
    state = x["reference_before_apply"]
    ticket = x["prepared"]["ticket"]
    require(ticket["action"] == "aS" and state["phase_set"] == ["q5"], x["ordinal"])
    competitor = next(a for a in x["fixture"]["actions"] if a["name"] == "aE")
    start = competitor["time_window"]["not_before_ns"]
    reason = {
        "candidate_forecast_revoked": not state["forecast.aS"]["qualified"],
        "budget_spent": state["@budget"]["errors"] + int(state["forecast.aS"]["upper"][0])
                        > x["fixture"]["limits"][0],
        "relevant_task_finished": not state["task.required.open"],
        "temporal_competitor_eligibility_changes":
            start is not None and ticket["prepared_ns"] < start <= x["reference_before_apply_ns"],
    }
    active = {k for k, flag in reason.items() if flag}
    require(active == ({x["condition"]} & reason.keys()), x["ordinal"])
    require(state["task.unrelated.open"] == (x["condition"] != "unrelated_task_finished"), x["ordinal"])
    return bool(active)


def check_use(x):
    """Cross-check a local commit against the coordinator, client and HTTP service."""
    name = x["ordinal"]
    applied = x["bindings"]["current"] == x["bindings"]["original"] + 1
    require(x["technical_complete"] and applied == (x["receipt"]["applied_ns"] is not None), name)
    confirmed = [e for e in x["coordinator_audit"] if e["kind"] == "postcondition_observed"
                 and e["receipt"]["status"] == "confirmed"]
    require(len(confirmed) == int(applied), name)
    expected = [409, 200, 200] if applied else [200, 200, 409]
    probes = [x["probes"][k] for k in ("old_binding", "current_binding", "unapplied_next_binding")]
    events = x["http_server_events"]
    for role, probe, status in zip(("old-probe", "current-probe", "next-probe"), probes, expected):
        require(probe["status"] == status, name)
        require([(e["status"], e["body_sha256"]) for e in events if e["role"] == role]
                == [(status, probe["body_sha256"])], name)
    good = 0
    requests = x["legitimate_requests"]
    require(sorted(r["slot"] for r in requests) == list(range(20)), name)
    for r in requests:
        obj = r["object_reply"]
        body = bytes.fromhex(obj["body_hex"])
        digest = hashlib.sha256(body).hexdigest()
        require([(e["status"], e["body_sha256"]) for e in events if e["role"] == "legitimate"
                 and e["path"] == "/object" and e["slot"] == str(r["slot"])]
                == [(obj["status"], digest)], name)
        correct = (r["binding_reply"]["status"] == obj["status"] == 200
                   and body == b"article5 ordinary service document\nalpha\nbeta\ngamma\n")
        # MEASUREMENT_PLAN.json, request_deadline_ns. Separate from the p95 limit.
        timely = r["returned_ns"] - r["scheduled_ns"] <= 100_000_000
        require((correct, timely) == (r["correct"], r["timely"]), name)
        good += correct and timely
    return applied, good


def coordination(z):
    prefix = "article5_primary_01/episode-"
    files = [f"{prefix}{i:03}.json" for i in range(144)]
    require(sorted(n for n in z.namelist() if n.startswith(prefix)) == files, prefix)
    groups = {"precheck_control": Counter(), "atomic_revalidation": Counter()}
    pairs = {}
    for i, file in enumerate(files):
        x = json.loads(z.read(file))
        require(x["ordinal"] == i and x["protocol"] in groups, file)
        invalid = invalidated(x)
        applied, good = check_use(x)
        key = (x["block"], x["condition"])
        pair = pairs.setdefault(key, {})
        require(x["protocol"] not in pair, file)
        pair[x["protocol"]] = invalid
        groups[x["protocol"]].update(episodes=1, invalidated=int(invalid), eligible=int(not invalid),
                                     applied_when_invalid=int(invalid and applied),
                                     applied_when_eligible=int(not invalid and applied),
                                     confirmed=int(applied), planned=20, correct_timely=good, probes=3)
    require(len(pairs) == 72 and all(pair.keys() == groups.keys() and len(set(pair.values())) == 1
                                     for pair in pairs.values()), "Protocol pairing mismatch")
    return {"pairs": len(pairs), "by_protocol": groups}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with archive(PINS["article4"]) as z4, archive(PINS["article5"]) as z5:
        result = {
            "sources": PINS,
            "scope": "Archived local service trials. No attack outcome or independent corporate labels.",
            "article4": {
                "U1": service(z4, 1),
                "U2": service(z4, 2),
                "qualification_only": {f"U{c}": service(z4, c, "qualification") for c in (1, 2)},
                "rescoring": "U_src, U1 and U2 on the same recorded actions in each group. "
                             "Not a policy rerun. U2 did not exist in cycle 1. No new observations.",
            },
            "article5": coordination(z5),
        }
    dest = HERE / "service.json"
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.verify:
        require(dest.read_text(encoding="utf-8") == output, "Summary mismatch")
        print("Verified 36 qualification and 144 evaluation episodes and 72 protocol pairs.")
    elif args.write:
        with dest.open("x", encoding="utf-8", newline="\n") as out:
            out.write(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
