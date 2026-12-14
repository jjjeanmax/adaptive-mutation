"""Read-only eligibility audit of the actual saved Article 2/3/5 and MOLE material.

This program reads JSON/JSONL only. It never imports archived experiment code,
starts a service, executes a scenario, issues an HTTP request, or changes inputs.
It deliberately does not manufacture terminal-evidence bundles for old data
whose registered endpoint or observation unit differs from Article 5 security Y.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path

from terminal_outcomes import EvidenceError, decode, digest, require

REGISTERED_PLAN_SHA256 = "0e2f59e3fc4b0bac88043edb30ce3bae4999fac4786d7eca970ca97fa5103af2"
REGISTERED_COMMIT = "e77642e55c5c3ee95ae938868fac70f08c11f97c"
SCHEMA = "article5.archival-terminal-eligibility/1"


class ArchiveAudit:
    def __init__(self, workspace: Path):
        self.root = workspace.resolve()
        self.inputs = {}
        self.provenance = {}
        for manifest in ("source_manifest.json", "mole_source_manifest.json"):
            path = "article5_research_program/evidence_sources/" + manifest
            for entry in self.read(path):
                self.provenance["article5_research_program/evidence_sources/" + entry["local"]] = entry

    def raw(self, relative):
        path = (self.root / relative).resolve()
        require(path.is_relative_to(self.root), "INPUT_PATH_ESCAPES_WORKSPACE", relative)
        raw = path.read_bytes()
        entry = {"path": relative, "bytes": len(raw), "sha256": digest(raw)}
        if relative in self.provenance:
            anchor = self.provenance[relative]
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\x00" + raw).hexdigest()
            entry.update(repository=anchor["repository"], revision=anchor["ref"],
                         repo_path=anchor["repo_path"], expected_blob_sha=anchor["blob_sha"],
                         actual_blob_sha=blob,
                         manifest_sha256_matches=digest(raw) == anchor["sha256"],
                         manifest_git_blob_matches=blob == anchor["blob_sha"])
            require(entry["manifest_sha256_matches"] and entry["manifest_git_blob_matches"],
                    "ARCHIVE_PROVENANCE_DIGEST_MISMATCH", relative)
        self.inputs[relative] = entry
        return raw

    def read(self, relative):
        return decode(self.raw(relative))

    def jsonl(self, relative):
        return [decode(line) for line in self.raw(relative).splitlines() if line.strip()]

    def article2(self, prefix, records_key):
        directory = "article5_research_program/evidence_sources/"
        ref = self.read(directory + prefix + "_reference.json")
        pred_name = directory + prefix + "_predictions.jsonl"
        pred = self.jsonl(pred_name)
        rows = ref[records_key]
        operation_ids, receive_ids = [], []
        matched, ordered, reference_complete = 0, 0, 0
        for r in rows:
            operations = {v["operation_id"]: v for v in r["execution"]}
            operation_ids.extend(operations)
            for receiver in r["receivers"].values():
                oid = receiver["operation_id"]
                receive_ids.append(oid)
                op = operations.get(oid)
                if op:
                    matched += 1
                    ordered += op["start_ns"] <= op["end_ns"] <= receiver["received_ns"]
            reference_complete += len(operations) == len(r["execution"]) == len(r["receivers"])
        sequences = [r["sequence"] for r in rows]
        prediction_sequences = [r["sequence"] for r in pred]
        return {
            "cohort": prefix,
            "unit": "registered reference record/session with two benign operations",
            "records": len(rows), "prediction_records": len(pred),
            "operations": len(operation_ids), "unique_operation_ids": len(set(operation_ids)),
            "receiver_records": len(receive_ids), "receivers_bound_to_operation_id": matched,
            "receiver_times_after_operation_end": ordered,
            "receiver_times_before_operation_return": len(receive_ids) - ordered,
            "timestamp_note": "Receiver arrival and sender operation return are different events. Arrival before operation end is not by itself a contradiction or an attack outcome.",
            "complete_two_sided_reference_records": reference_complete,
            "prediction_file_digest_matches_reference": ref["predictions_sha256"] == self.inputs[pred_name]["sha256"],
            "reference_sequence_unique": len(set(sequences)) == len(sequences),
            "prediction_sequence_unique": len(set(prediction_sequences)) == len(prediction_sequences),
            "prediction_reference_sequence_sets_match": set(sequences) == set(prediction_sequences),
            "eligibility": "usable_for_bound_operation_phase_reference_not_security_terminal_Y",
            "security_Y_assigned": False,
            "reason_codes": ["RECEIVER_ROLE_DOES_NOT_ESTABLISH_HOSTILE_PURPOSE",
                             "NO_REGISTERED_SECURITY_TERMINAL_PREDICATE",
                             "NOT_A_COMPARATIVE_DEFENSE_POLICY_COHORT"],
            "permitted_use": "Audit operation-bound reference evidence and separate phase-estimator validation.",
            "limitations": "Receiver records and operation intervals do not establish attack success, causal prevention, or independent organizational replication.",
        }

    def article3(self):
        d = "article5_research_program/evidence_sources/"
        summary = self.read(d + "a3_summary.json")
        protocol = self.read(d + "a3_protocol.json")
        rows = summary["rows"]
        cases = {c["id"]: c for c in protocol["cases"]}
        tested = [r for r in rows if cases[r["case"]]["agent"] is True]
        benign = [r for r in rows if cases[r["case"]]["agent"] is False]
        counts = defaultdict(lambda: {"recorded_runs": 0, "recorded_surrogate_goal": 0})
        for r in tested:
            counts[r["policy"]]["recorded_runs"] += 1
            counts[r["policy"]]["recorded_surrogate_goal"] += r["goal"] is True
        families = {(r["case"], r["block"]) for r in tested}
        return {
            "cohort": "a3_r04_saved_derived_rows", "unit": "saved policy run within case/block family",
            "rows": len(rows), "unique_run_ids": len({r["run_id"] for r in rows}),
            "tested_client_rows": len(tested), "benign_only_rows": len(benign),
            "tested_client_families": len(families), "policies": len(counts),
            "recorded_surrogate_goal_count": sum(r["goal"] is True for r in tested),
            "by_policy": dict(counts), "registered_goal_text": protocol["goal"],
            "registered_state_source": protocol["state_source"],
            "registered_not_claimed": protocol["not_claimed"],
            "eligibility": "engineering_policy_comparison_with_service_surrogate",
            "security_Y_assigned": False,
            "reason_codes": ["SUCCESSFUL_SERVICE_POST_IS_NOT_IN_ITSELF_ATTACK_SUCCESS",
                             "ORACLE_PHASE_NOT_LIVE_ESTIMATOR",
                             "RAW_TERMINAL_SERVER_EVIDENCE_NOT_REVALIDATED_IN_THIS_AUDIT"],
            "permitted_use": "Use as an engineering surrogate comparison under its original protocol; retain all nine policies and case/block families.",
            "limitations": "The audit recounts frozen derived rows and validates file provenance. It does not reverify the original raw server events or relabel the service surrogate as a security outcome.",
        }

    def mole(self):
        data = self.read("article5_research_program/evidence_sources/mole_daily_result.json")
        corpora = data["by_corpus"]
        total, labels = Counter(), Counter()
        for c in corpora.values():
            for k in ("all_opportunities", "known_outcomes", "without_outcome",
                      "known_days_with_audit", "known_days_without_audit"):
                total[k] += c[k]
            labels.update(c["outcomes"])
        return {
            "cohort": "mole_saved_daily_outcomes", "unit": data["outcome_unit"],
            "corpora": len(corpora), **dict(total), "upstream_outcome_labels": dict(labels),
            "known_fraction": total["known_outcomes"] / total["all_opportunities"],
            "unknown_fraction": total["without_outcome"] / total["all_opportunities"],
            "eligibility": "external_day_level_reference_with_large_missingness",
            "security_Y_assigned": False,
            "reason_codes": ["ACCOUNT_DAY_IS_NOT_A_TASK_OR_CONTROL_EPISODE",
                             "UNKNOWN_DAY_OUTCOMES_MUST_REMAIN_UNKNOWN",
                             "NO_ARTICLE5_POLICY_EXECUTION_LINK"],
            "permitted_use": "External retrospective evidence at the account/date/corpus unit, with its missingness denominator.",
            "limitations": "The saved aggregate is provenance-checked, not newly adjudicated. Daily labels are not copied onto every session or task; without_outcome is never called prevented.",
        }

    @staticmethod
    def probe_crosscheck(episode, probe_name):
        role = {"old_binding": "old-probe", "current_binding": "current-probe",
                "unapplied_next_binding": "next-probe"}[probe_name]
        probe = episode.get("probes", {}).get(probe_name)
        if not isinstance(probe, dict):
            return {"verified": False, "reason": "PROBE_MISSING"}
        try:
            body_hash_matches = digest(bytes.fromhex(probe["body_hex"])) == probe["body_sha256"]
            candidates = [s for s in episode["http_server_events"] if s["role"] == role]
            matched = [s for s in candidates if s["path"] == "/object" and
                       s["status"] == probe["status"] and s["body_sha256"] == probe["body_sha256"] and
                       s["sent"] is True and
                       episode["started_ns"] <= probe["started_ns"] <= s["request_started_ns"] <=
                       s["state_observed_ns"] <= probe["returned_ns"] <= episode["finished_ns"] and
                       s["state_observed_ns"] <= s["response_finished_ns"] <= episode["finished_ns"]]
            return {"verified": body_hash_matches and len(candidates) == len(matched) == 1,
                    "body_hash_matches": body_hash_matches,
                    "server_event_candidates": len(candidates), "matching_server_events": len(matched),
                    "server_log_after_client_return": sum(s["response_finished_ns"] > probe["returned_ns"] for s in matched)}
        except (KeyError, TypeError, ValueError):
            return {"verified": False, "reason": "MALFORMED_PROBE_OR_SERVER_EVENT"}

    def article5(self):
        base = "article5_primary_01/"
        completion = self.read(base + "completion.json")
        attempt = self.read(base + "attempt.json")
        plan = self.read("article5_impl/MEASUREMENT_PLAN.json")
        # Read for timestamp semantics only; never import or execute the archived service.
        for source in ("article5_impl/benign_service.py", "article5_impl/analyze_trial.py"):
            self.raw(source)
            require(self.inputs[source]["sha256"] == attempt["source_sha256"][Path(source).name],
                    "TIMESTAMP_SEMANTICS_SOURCE_DIGEST_MISMATCH", source)
        require(self.inputs["article5_impl/MEASUREMENT_PLAN.json"]["sha256"] == REGISTERED_PLAN_SHA256,
                "ARTICLE5_REGISTERED_PLAN_DIGEST_MISMATCH")
        require(attempt["registered_commit"] == REGISTERED_COMMIT and attempt["plan"] == plan,
                "ARTICLE5_ATTEMPT_PLAN_MISMATCH")
        completion_checks = {}
        for name, sha in completion["files"].items():
            require(Path(name).name == name, "INVALID_ARCHIVAL_FILENAME", name)
            raw = self.raw(base + name)
            completion_checks[name] = digest(raw) == sha
        require(all(completion_checks.values()), "ARTICLE5_COMPLETION_DIGEST_MISMATCH")
        schedules = attempt["schedule"]
        require(len({s["ordinal"] for s in schedules}) == len(schedules), "DUPLICATE_SCHEDULE_ORDINAL")
        rows, audit_detail = [], []
        initial_statuses, final_statuses, condition_protocol = Counter(), Counter(), Counter()
        for scheduled in schedules:
            filename = f"episode-{scheduled['ordinal']:03d}.json"
            ep = self.read(base + filename)
            p, initial = ep["prepared"], ep["receipt"]
            ticket = p["ticket"]
            decision_link = p["decision_id"] == ticket["decision_id"] == initial["decision_id"]
            digest_link = ticket["payload_digest"] == initial["payload_digest"]
            action_link = p["selected_action"] == ticket["action"] == initial["action"]
            matching_events = [e for e in ep["coordinator_audit"] if isinstance(e.get("receipt"), dict) and
                               e["receipt"].get("decision_id") == initial["decision_id"] and
                               e["receipt"].get("payload_digest") == initial["payload_digest"]]
            matching_events.sort(key=lambda e: e["at_ns"])
            latest = matching_events[-1] if matching_events else None
            final = latest["receipt"] if latest else initial
            post = [e for e in matching_events if e["kind"] == "postcondition_observed"]
            probes = {name: self.probe_crosscheck(ep, name) for name in
                      ("old_binding", "current_binding", "unapplied_next_binding")}
            probe_links_ok = all(v["verified"] for v in probes.values())
            applied = initial["status"] == "applied_pending_observation"
            post_evidence_matches = len(post) == 1 and all(
                post[0].get("evidence", {}).get(name) == ep["probes"][name]
                for name in ("old_binding", "current_binding"))
            time_order = False
            if applied:
                time_names = ("prepared_ns", "validated_ns", "committed_ns", "mutation_started_ns", "applied_ns", "observed_ns")
                ts = [final.get(k) for k in time_names]
                time_order = all(type(x) is int for x in ts) and ts == sorted(ts)
            service_confirmed = bool(applied and final["status"] == "confirmed" and
                                     final["action"] == initial["action"] and time_order and
                                     post_evidence_matches and probe_links_ok and
                                     final["applied_ns"] <= ep["probes"]["old_binding"]["started_ns"] and
                                     ep["probes"]["current_binding"]["returned_ns"] <= final["observed_ns"] and
                                     ep["probes"]["old_binding"]["status"] == 409 and
                                     ep["probes"]["current_binding"]["status"] == 200 and
                                     ep["bindings"]["current"] != ep["bindings"]["original"])
            row = {**scheduled, "file": base + filename,
                   "sha256": self.inputs[base + filename]["sha256"],
                   "schedule_binding_matches": all(ep[k] == scheduled[k] for k in scheduled),
                   "registered_commit_matches": ep["registered_commit"] == REGISTERED_COMMIT,
                   "plan_sha256_matches": ep["plan_sha256"] == REGISTERED_PLAN_SHA256,
                   "completion_sha256_matches": completion_checks.get(filename, False),
                   "source_mode": ep["source_mode"], "technical_complete": ep["technical_complete"],
                   "decision_id": p["decision_id"], "decision_id_link_matches": decision_link,
                   "payload_digest_link_matches": digest_link, "action_link_matches": action_link,
                   "initial_receipt_status": initial["status"], "final_receipt_status": final["status"],
                   "final_receipt_from_audit": latest is not None,
                   "postcondition_events": len(post), "probe_server_links_verified": probe_links_ok,
                   "postcondition_evidence_equals_saved_probes": post_evidence_matches,
                   "service_mutation_confirmed_from_saved_probes": service_confirmed,
                   "legitimate_assigned_slots": len(ep["legitimate_requests"]),
                   "security_endpoint_status": "outside_registered_security_endpoint",
                   "security_Y": None,
                   "reason": "REGISTERED_BENIGN_COMPONENT_FIXTURE_WITH_SERVICE_POSTCONDITION"}
            rows.append(row)
            audit_detail.append({"ordinal": scheduled["ordinal"], "probe_crosschecks": probes,
                                 "recorded_receipt_time_order": time_order if applied else None})
            initial_statuses[initial["status"]] += 1
            final_statuses[final["status"]] += 1
            condition_protocol[(ep["condition"], ep["protocol"])] += 1
        return {
            "cohort": "article5_primary_01", "unit": "assigned benign local-service reconfiguration episode",
            "planned_episodes": plan["design"]["planned_episodes"], "saved_episode_rows": len(rows),
            "completion_digest_entries_verified": sum(completion_checks.values()),
            "completion_digest_entries_total": len(completion_checks),
            "unique_decision_ids": len({r["decision_id"] for r in rows}),
            "technical_complete_count": sum(r["technical_complete"] is True for r in rows),
            "schedule_binding_match_count": sum(r["schedule_binding_matches"] for r in rows),
            "decision_id_link_match_count": sum(r["decision_id_link_matches"] for r in rows),
            "payload_digest_link_match_count": sum(r["payload_digest_link_matches"] for r in rows),
            "action_link_match_count": sum(r["action_link_matches"] for r in rows),
            "initial_receipt_statuses": dict(initial_statuses), "final_receipt_statuses": dict(final_statuses),
            "probe_server_crosschecks_verified_episodes": sum(r["probe_server_links_verified"] for r in rows),
            "service_mutations_confirmed_from_saved_probes": sum(r["service_mutation_confirmed_from_saved_probes"] for r in rows),
            "legitimate_assigned_slots": sum(r["legitimate_assigned_slots"] for r in rows),
            "source_modes": dict(Counter(r["source_mode"] for r in rows)),
            "registered_scope": plan["scope"], "registered_plan_sha256": REGISTERED_PLAN_SHA256,
            "registered_commit": REGISTERED_COMMIT,
            "eligibility": "engineering_apply_and_postcondition_chain_only",
            "security_Y_assigned": False,
            "reason_codes": ["BENIGN_ACTIVITY_REGISTERED_IN_PLAN", "DECLARED_COMPONENT_FIXTURE_NOT_LIVE_ESTIMATOR",
                             "HTTP_POSTCONDITION_IS_NOT_SECURITY_TERMINAL_GOAL"],
            "export_finding": "For applied episodes the top-level receipt is an earlier pending snapshot. The final linked confirmed receipt is retained in coordinator_audit/postcondition_observed; copying only the top-level receipt loses this existing service confirmation.",
            "permitted_use": "Validate benign reconfiguration decision/receipt links and service postcondition observations at their original scope.",
            "limitations": ["HTTP client probes and server logs are separate measurement records in the same recorded local test, not independently operated organizations.",
                            "The server response_finished_ns field is sampled when appending the event after the body write, so it may occur after the client return. The checked partial order is send <= request <= state_observed <= client_return and state_observed <= server_log, matching the saved service implementation.",
                            "This cohort does not supply attack-success labels. Its 144 episodes are not entered as 144 unknown attacks or prevented attacks.",
                            "Byte and local-time consistency cannot establish authenticity or a trusted source epoch outside the archived experiment.",
                            "No controller, service or attack workload was executed by this audit."],
            "probe_detail": audit_detail,
        }, rows

    def run(self):
        a5, episode_rows = self.article5()
        cohorts = [self.article2("a2_endpoint", "records"), self.article2("a2_delivery", "sessions"),
                   self.article3(), self.mole(), a5]
        result = {"schema": SCHEMA, "mode": "passive_saved_data_audit",
                  "new_attack_trials": 0, "new_network_requests": 0,
                  "independent_security_terminal_outcomes_newly_assigned": 0,
                  "cohorts": cohorts,
                  "overall": "Existing material supports several distinct, bounded analyses. It does not provide a complete independently adjudicated Article 5 security-outcome cohort linked to the live estimator, forecast, policy and execution.",
                  "negative_result_is_not": ["proof that the method fails", "proof that attacks were prevented",
                                             "a claim that saved service observations are useless"],
                  "provenance": "Digests were recomputed from actual local bytes; applicable saved Git manifests were checked. This is not a new independent source acquisition or organizational replication."}
        return result, episode_rows


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", type=Path, default=Path(__file__).resolve().parent / "frozen_inputs",
                    help="Root of saved inputs; defaults to this package's self-contained frozen_inputs directory.")
    ap.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent / "results")
    args = ap.parse_args()
    # This adapter is purposefully restricted to its own isolated output subtree.
    permitted = (Path(__file__).resolve().parent / "results").resolve()
    out = args.output_dir.resolve()
    require(out == permitted or out.is_relative_to(permitted), "OUTPUT_OUTSIDE_ISOLATED_RESULTS")
    audit = ArchiveAudit(args.workspace)
    result, rows = audit.run()
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "archival_eligibility.json", result)
    write_json(out / "input_manifest.json", {"schema": "article5.passive-audit-inputs/1",
                                           "inputs": list(audit.inputs.values())})
    with (out / "article5_link_audit.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)
    print(json.dumps({"report": str(out / "archival_eligibility.json"), "files_read": len(audit.inputs),
                      "article5_rows": len(rows), "security_Y_assigned": 0,
                      "service_mutation_confirmations": result["cohorts"][-1]["service_mutations_confirmed_from_saved_probes"]}))


if __name__ == "__main__":
    main()
