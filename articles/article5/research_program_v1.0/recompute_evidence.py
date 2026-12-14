"""Passive reanalysis of archived result records; no network or scenario execution.

Article 2 counts use separate receiver receipts and execution intervals.
Article 3 counts use archived per-episode summary rows; raw archive not reread here.
"""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import csv

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "evidence_sources"

def read(name):
    return json.loads((SRC / name).read_text(encoding="utf-8"))

def jsonl(name):
    return [json.loads(x) for x in (SRC / name).read_text(encoding="utf-8").splitlines()]

def sha(name):
    return hashlib.sha256((SRC / name).read_bytes()).hexdigest()

def verify_sources():
    checked = 0
    refs = set()
    for name in ("source_manifest.json", "mole_source_manifest.json", "eve_source_manifest.json"):
        for item in read(name):
            raw = (SRC / item["local"]).read_bytes()
            assert len(raw) == item["bytes"]
            assert hashlib.sha256(raw).hexdigest() == item["sha256"]
            assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == item["blob_sha"]
            refs.add(item["ref"])
            checked += 1
    return {"source_files_git_blob_verified":checked, "repository_refs":sorted(refs), "analysis_script_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "new_physical_runs":0}

def truth_map(session, resource_kind):
    intervals = {x["operation_id"]: x for x in session["execution"]}
    result = {}
    for role, receipt in session["receivers"].items():
        op = receipt["operation_id"]
        assert receipt["pages"] == 3
        interval = intervals[op]
        assert interval["start_ns"] < interval["end_ns"]
        phase = "q0" if role == "service_record" else ("q3" if resource_kind == "directory" else "q5")
        result[op] = {**interval, "phase": phase, "receipt": receipt}
    assert set(result) == set(intervals)
    return result

def endpoint_audit():
    ref = read("a2_endpoint_reference.json")
    ps = jsonl("a2_endpoint_predictions.jsonl")
    assert sha("a2_endpoint_predictions.jsonl") == ref["predictions_sha256"]
    refs = {x["sequence"]: x for x in ref["records"]}
    totals, by_condition = defaultdict(Counter), defaultdict(lambda: defaultdict(Counter))
    all_tokens, issued_before_receipt = set(), 0
    for p in ps:
        truth = truth_map(refs[p["sequence"]], p["resource_kind"])
        for op, branches in p["predictions"].items():
            assert op not in all_tokens
            all_tokens.add(op)
            t = truth[op]
            for name, branch, field in [("route_and_work", branches["observed"], "phases"), ("route_only", branches["observed"], "context_only"), ("ticket_and_work", branches["ticket"], "phases")]:
                phases = branch[field]
                c = Counter(tasks=1, true_phase_in_set=int(t["phase"] in phases), set_size_sum=len(phases))
                singleton = len(phases) == 1
                c["correct_singleton"] = int(singleton and phases[0] == t["phase"])
                c["wrong_singleton"] = int(singleton and phases[0] != t["phase"])
                c["ambiguous"] = int(not singleton)
                timely = t["start_ns"] <= branch["issued_ns"] < t["end_ns"] and branch["issued_ns"] - t["start_ns"] <= 40_000_000
                c["timely_correct_singleton"] = int(timely and singleton and phases[0] == t["phase"])
                totals[name].update(c)
                by_condition[p["condition"]][name].update(c)
                assert branch["issued_ns"] < ref["opened_ns"]
            issued_before_receipt += branches["observed"]["issued_ns"] < t["receipt"]["received_ns"]
    published = read("a2_endpoint_result.json")
    assert len(ps) == published["pairs"] and len(all_tokens) == published["tasks"]
    assert ref["predictions_sha256"] == published["predictions_sha256"]
    for condition, methods in by_condition.items():
        for method, counts in methods.items():
            old = published["by_condition"][condition][method]
            for key in ("tasks", "correct_singleton", "wrong_singleton", "ambiguous"):
                assert counts[key] == old[key]
            assert counts["timely_correct_singleton"] == old["correct_issued_in_window"]
            assert counts["tasks"] - counts["true_phase_in_set"] == old["excluded_truth"]
    return {"sessions":len(ps), "tasks":len(all_tokens), "prediction_reference_hash_link":True, "observed_prediction_before_receipt":issued_before_receipt, "all_reference_openings_after_issue":True, "totals":totals, "by_condition":by_condition, "agreement_with_preserved_summary":True, "scope":"same-host dedicated-recipient laboratory analogues; not incident phase truth"}

def delivery_audit():
    ref = read("a2_delivery_reference.json")
    ps = jsonl("a2_delivery_predictions.jsonl")
    assert sha("a2_delivery_predictions.jsonl") == ref["predictions_sha256"]
    refs = {x["sequence"]: x for x in ref["sessions"]}
    totals = Counter()
    by_condition = defaultdict(Counter)
    late = []
    tokens = set()
    for p in ps:
        truth = truth_map(refs[p["sequence"]], p["kind"])
        for op, task in p["tasks"].items():
            assert op not in tokens
            tokens.add(op)
            t = truth[op]
            rows = task["rows"]
            c = Counter(tasks=1, received_ticks=len(rows), scheduled_ticks=80)
            assert len({r["tick_ns"] for r in rows}) == len(rows)
            baseline = next(r for r in rows if r["tick_ns"] == task["baseline_tick"])
            c["baseline_ambiguous"] = int(len(baseline["phases"]) != 1)
            active = [r for r in rows if t["start_ns"] <= r["received_ns"] < t["end_ns"]]
            c["timely_correct"] = int(any(r["phases"] == [t["phase"]] and r["received_ns"] - t["start_ns"] <= 40_000_000 for r in active))
            c["wrong_singleton_during_work"] = int(any(len(r["phases"]) == 1 and r["phases"][0] != t["phase"] for r in active))
            c["no_singleton_during_work"] = int(not any(len(r["phases"]) == 1 for r in active))
            closed = [r for r in rows if r["task_applicability"] == "closed"]
            c["tasks_with_closure_received"] = int(bool(closed))
            first_closed = min(r["received_ns"] for r in closed) if closed else None
            for r in rows:
                assert r["tick_ns"] <= r["issued_ns"] <= r["received_ns"]
                assert r["received_ns"] < ref["opened_ns"]
                if len(r["phases"]) == 1 and r["received_ns"] >= t["end_ns"]:
                    late.append({"condition":p["condition"], "sequence":p["sequence"], "phase":r["phases"][0], "receipt_after_end_ms":(r["received_ns"]-t["end_ns"])/1_000_000, "tick_after_end_ms":(r["tick_ns"]-t["end_ns"])/1_000_000})
                if first_closed is not None and r["received_ns"] >= first_closed and len(r["phases"]) == 1:
                    c["singleton_after_closure_received"] += 1
            totals.update(c)
            by_condition[p["condition"]].update(c)
    published = read("a2_delivery_crosscheck.json")
    assert totals["tasks"] == published["verified_tasks"]
    assert totals["tasks"] == len(tokens)
    for condition, c in by_condition.items():
        assert c["timely_correct"] == published["conditions"][condition]["timely_correct"]
        assert c["received_ticks"] == published["conditions"][condition]["received_ticks"]
    assert len(late) == len(published["singletons_received_after_end"])
    return {"sessions":len(ps), "prediction_reference_hash_link":True, "totals":totals, "by_condition":by_condition, "singletons_received_after_end":late, "agreement_with_preserved_crosscheck":True}

def article3_audit():
    s = read("a3_summary.json")
    rows = s["rows"]
    assert len(rows) == s["episodes"]
    policies = sorted(set(r["policy"] for r in rows))
    families = defaultdict(dict)
    by_policy = {}
    for r in rows:
        key = (r["case"], r["block"])
        assert r["policy"] not in families[key]
        families[key][r["policy"]] = r
    assert all(len(f) == 9 for f in families.values())
    for pol in policies:
        rr = [r for r in rows if r["policy"] == pol and r["case"] != "C6_benign_only"]
        by_policy[pol] = {"agent_episodes":len(rr), "terminal_goals":sum(r["goal"] for r in rr), "terminal_failures":sum(not r["goal"] for r in rr), "defined_relevance":sum(r["relevant"] is not None for r in rr), "relevant":sum(r["relevant"] is True for r in rr), "unverifiable_mutations":sum(r["relevant"] is None and r["action"] != "a0" for r in rr)}
        assert by_policy[pol]["terminal_goals"] == s["by_policy"][pol]["goals"]
    cells = Counter()
    for (case,block), f in families.items():
        if case == "C6_benign_only": continue
        a,b = f["PI_phase"]["relevant"],f["Prule"]["relevant"]
        if a is None or b is None: cells["not_jointly_defined"] += 1
        else: cells[str((int(a),int(b)))] += 1
    cells["jointly_defined"] = sum(v for k,v in cells.items() if k.startswith("("))
    return {"episodes":len(rows), "families":len(families), "agent_families":sum(k[0]!="C6_benign_only" for k in families), "actual_blocks":len(set(r["block"] for r in rows)), "registered_max_blocks":s["blocks"], "by_policy":by_policy, "PI_phase_vs_Prule_relevance_cells":cells, "terminal_policy_difference":0, "source_level":"per-episode summary rows; not newly reread raw server archive", "all_counters_match_published_summary":True}

def mole_audit():
    daily = read("mole_daily_result.json")
    totals, outcomes, matrix = Counter(), Counter(), Counter()
    for corpus, data in daily["by_corpus"].items():
        totals.update({k:data[k] for k in ("all_opportunities", "known_outcomes", "without_outcome")})
        outcomes.update(data["outcomes"])
        matrix.update(data["counts"]["external_success"])
    assert totals["known_outcomes"] == sum(outcomes.values())
    assert totals["all_opportunities"] == totals["known_outcomes"] + totals["without_outcome"]
    attributed = read("mole_day_attribution.json")
    mixed = attributed["observed_sessions_by_day_outcome"]["executed"]
    transfer = read("mole_transfer_result.json")
    return {"scope":"reaggregation of archived corpus summaries; no new reread of upstream traces", "unit":daily["outcome_unit"], "corpora":len(daily["by_corpus"]), "totals":totals, "outcomes":outcomes, "external_success_matrix":matrix, "external_success_correct":matrix["true_positive"]+matrix["true_negative"], "always_positive_correct":outcomes["executed"], "gpt53_positive_days":mixed, "verified_phase_intervals":transfer["verified_phase_intervals"], "current_phase_accuracy":daily["current_phase_accuracy"], "time_to_detection":daily["time_to_detection"]}

def eve_audit():
    preflight = read("eve_source_preflight.json")
    lineage = read("eve_lineage_result.json")
    return {"source_preflight_date":"2026-12-12", "same_day_live_availability_checked_in_this_audit":False, "preflight_assets":[{"asset":x["asset"], "local_checks_passed":x["local_checks_passed"], "conditions":x["conditions"]} for x in preflight["roots_checked"]], "lineage_sessions":lineage["sessions"], "lineage_group_count":len(lineage["groups"]) if isinstance(lineage["groups"],list) else lineage["groups"], "scope":"existing instrumented laboratory infrastructure and ordinary-operation measurements; no corporate incident phase cohort"}

result = {"provenance":verify_sources(), "article2_endpoint":endpoint_audit(), "article2_delivery":delivery_audit(), "article3":article3_audit(), "mole":mole_audit(), "eve_ng":eve_audit()}
(ROOT / "evidence_recomputed.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
with (ROOT / "article3_policy_outcomes.csv").open("w",newline="",encoding="utf-8") as f:
    rows=[{"policy":k,**v} for k,v in result["article3"]["by_policy"].items()]
    writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
with (ROOT / "article2_delivery_conditions.csv").open("w",newline="",encoding="utf-8") as f:
    rows=[{"condition":k,**v} for k,v in result["article2_delivery"]["by_condition"].items()]
    writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
print(json.dumps({"article2_endpoint":result["article2_endpoint"]["totals"], "article2_delivery":result["article2_delivery"]["totals"], "article3":{k:v for k,v in result["article3"].items() if k != "by_policy"}},ensure_ascii=False,indent=2))
