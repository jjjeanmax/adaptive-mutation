"""Independent, post-action case annotation; never import or query a model.

Callers supply the five values returned by the V2 protected-source loader.
The complete snapshot is an annotation oracle only: it is never returned as
features, used to backfill a receipt, or substituted for runtime causal gates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import uuid

LAB = Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
from authorization_evidence import ContextAdmission, admit_authorization_windows
from enterprise_context import NativeEvidenceSnapshot
import authz_context

NATIVE_KIND = "measured_native_authorization_snapshot_first_receipts_v2"
HTTP_KIND = "measured_api_authorization_snapshot_first_receipts_v2"
MODES = {
    "normal": ("http", 0, "normal"), "normal_retry": ("http", 0, "normal_retry"),
    "authorized_routes": ("http", 0, "route_probe"),
    "authorized_credentials": ("http", 0, "credential_probe"),
    "offscope_routes": ("http", 1, "route_probe"),
    "offscope_credentials": ("http", 2, "credential_probe"),
    "authorized_inventory": ("native", 0, "inventory"),
    "authorized_remote": ("native", 0, "remote_inventory"),
    "authorized_read": ("native", 0, "read_fixture"),
    "offscope_inventory": ("native", 3, "inventory"),
    "offscope_remote": ("native", 4, "remote_inventory"),
    "offscope_read": ("native", 5, "read_fixture"),
    "within_scope_compromised_inventory": ("native", 3, "inventory"),
}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"


def digest(raw):return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:raise ValueError(reason)


def finite(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0, "invalid_reference_time")
    return float(value)


def _interval(value):
    require(isinstance(value, dict), "actual_action_reference_interval_required")
    before, after = finite(value.get("reference_before_epoch")), finite(value.get("reference_received_epoch"))
    require(before <= after, "invalid_action_reference_interval")
    return before, after


def _plan(plan):
    require(isinstance(plan, dict) and plan.get("kind") == "operator_case_plan_not_estimator_input_or_observed_truth", "private_operator_case_plan_required")
    require(plan.get("fixed_control_mode") in MODES, "unknown_closed_case_mode")
    channel, state, action = MODES[plan["fixed_control_mode"]]
    require(plan.get("channel") == channel and type(plan.get("planned_state_if_independent_audit_confirms")) is int
            and plan["planned_state_if_independent_audit_confirms"] == state, "plan_mode_target_disagreement")
    require(re.fullmatch(r"(?:emp|qa)_(?:tr|va|te)", str(plan.get("actual_principal_to_authenticate"))) is not None, "actual_cohort_principal_required")
    require(channel != "native" or plan.get("native_actions") == [action], "one_native_action_required")
    return channel, state, action


def _assessment(admission, identifier, principal, *, approved=None, oracle_value=None):
    value = oracle_value if oracle_value is not None else admission.assessments_by_event.get(identifier)
    require(value is not None and value.available and value.to_dict()["principal_id"] == principal
            and value.source_context["identity_verified"] is True, "actual_registered_actor_not_confirmed")
    context = value.source_context
    if approved is True:
        require(all(context.get(key) is True for key in ("approved_ticket_active", "scope_match", "window_valid")), "signed_scope_or_time_not_confirmed")
    elif approved is False:
        require(not all(context.get(key) is True for key in ("approved_ticket_active", "scope_match", "window_valid")), "planned_offscope_action_was_authorized")
    return value


def _same_process(first, second):
    return all(first.get(key) == second.get(key) and first.get(key) for key in ("asset_id", "boot_id", "process_ref", "session_id"))


def _complete_native_context(facts, sources, certificate, source_execution):
    """Post-action oracle joins complete raw proof; never mutates admission."""
    owner = {}
    for source in sources:
        require(source.__class__.__name__ == "ObservedSource" and source.__class__.__module__ == "native_v2_context", "typed_independently_read_native_source_required")
        for fact in source.facts:
            require(fact["event_id"] not in owner, "duplicate_raw_native_oracle_fact")
            owner[fact["event_id"]] = source
    require(set(owner) == {f["event_id"] for f in facts}, "complete_raw_native_oracle_inventory_required")
    origin = owner[source_execution["event_id"]]
    origin_detail = origin.envelopes_by_event[source_execution["event_id"]]
    peer = origin.auth_by_session[origin_detail["auth_key"]]["native"]["peer_certificate_sha256"]
    require(peer == certificate, "raw_source_actor_certificate_disagreement")
    mappings = [v for v in origin.context_enrollment["outgoing_credentials"] if v["peer_certificate_sha256"] == peer]
    operations = {"execution_context": "open_session", "discovery_action": "inventory", "collection_action": "read_fixture",
                  "remote_connection": "remote_inventory", "remote_authentication": "open_session", "remote_session_open": "open_session"}
    result = {}
    for fact in facts:
        source = owner[fact["event_id"]];detail = source.envelopes_by_event[fact["event_id"]]
        raw_fact = next(v for v in source.facts if v["event_id"] == fact["event_id"])
        require(all(fact.get(k) == v for k, v in raw_fact.items()), "raw_canonical_native_oracle_disagreement")
        actual_peer = source.auth_by_session[detail["auth_key"]]["native"]["peer_certificate_sha256"]
        if fact["asset_id"] == "DMZ":require(actual_peer == peer, "raw_native_source_peer_changed")
        else:
            remote = next(v for v in facts if v["operation"] == "remote_connection")
            selected = origin.envelopes_by_event[remote["event_id"]]["envelope"]["selected_outgoing_certificate_sha256"]
            require(len(mappings) == 1 and mappings[0]["certificate_sha256"] == selected == actual_peer, "raw_remote_outgoing_leaf_chain_disagreement")
        result[fact["event_id"]] = authz_context.assess_context(source.registry, peer_certificate_sha256=peer,
            asset_id=fact["asset_id"], operation=operations[fact["operation"]],
            server_epoch=detail["envelope"]["native"]["occurred_epoch"])
    return result


def _native(plan, controller, loaded, phases, raw_sources=None):
    rows, _, snapshot, _, admission = loaded
    action = MODES[plan["fixed_control_mode"]][2]
    require(isinstance(snapshot, NativeEvidenceSnapshot), "complete_verified_native_snapshot_required")
    require(isinstance(controller, dict) and controller.get("status") == "cohort_native_one_action_completed"
            and controller.get("kind") == "operator_control_not_observation" and controller.get("native_evidence") is False
            and controller.get("action") == action, "closed_native_action_not_completed")
    require(controller.get("split") == plan["actual_principal_to_authenticate"].split("_")[-1], "controller_actor_split_disagreement")
    responses = controller.get("responses")
    require(isinstance(responses, list) and len(responses) == 2 and [r.get("operation") for r in responses] == ["open_session", action]
            and all(r.get("native_evidence") is False and r.get("response", {}).get("result") == "success" for r in responses), "one_successful_native_action_required")
    for response in responses:
        require(finite(response.get("operator_started_epoch")) <= finite(response.get("operator_received_epoch")), "invalid_inner_operator_interval")
    result = responses[-1]["response"]
    if action == "read_fixture":
        require(type(result.get("bytes_read")) is int and result["bytes_read"] > 0 and re.fullmatch(r"[a-f0-9]{64}", str(result.get("sha256"))), "actual_local_collection_response_required")
    else:require(isinstance(result.get("inventory"), dict) and bool(result["inventory"]), "actual_inventory_response_required")
    _, completed = _interval(phases.get("action_interval"))
    facts = list(snapshot.facts)
    require(facts and all(f.get("result") == "success" for f in facts), "native_action_has_unconfirmed_outcome")
    opened = responses[0]["response"]
    executions = [f for f in facts if f["operation"] == "execution_context" and f["asset_id"] == "DMZ" and f["session_id"] == opened.get("session_id")]
    require(len(executions) == 1, "actual_source_execution_session_missing_or_ambiguous")
    execution = executions[0]
    anchors = [execution]
    if action in {"inventory", "read_fixture"}:
        operation = "discovery_action" if action == "inventory" else "collection_action"
        effects = [f for f in facts if f["operation"] == operation and _same_process(f, execution)]
        require(len(effects) == 1, "same_process_native_action_effect_missing_or_ambiguous")
        anchors += effects
    else:
        remotes = [f for f in facts if f["operation"] == "remote_connection" and _same_process(f, execution)]
        require(len(remotes) == 1, "same_process_remote_connection_missing_or_ambiguous")
        remote = remotes[0]
        require(remote.get("source_asset_id") == "DMZ" and remote.get("target_asset_id") == "INTERNAL", "wrong_native_remote_assets")
        join = ("connection_id", "auth_session_id", "source_asset_id", "target_asset_id")
        require(all(remote.get(k) for k in join), "complete_native_remote_join_required")
        targets = [f for f in facts if f["operation"] in {"remote_authentication", "remote_session_open"}
                   and all(f.get(k) == remote[k] for k in join)]
        require(len(targets) == 2 and {f["operation"] for f in targets} == {"remote_authentication", "remote_session_open"}
                and _same_process(*targets), "exact_target_auth_session_process_chain_required")
        target_exec = [f for f in facts if f["operation"] == "execution_context" and _same_process(f, targets[0])]
        target_effect = [f for f in facts if f["operation"] == "discovery_action" and _same_process(f, targets[0])]
        require(len(target_exec) == len(target_effect) == 1, "actual_target_execution_inventory_missing")
        anchors += [remote, *targets, *target_exec, *target_effect]
    require({f["event_id"] for f in anchors} == {f["event_id"] for f in facts}, "unexpected_native_case_activity")
    require(all(execution["occurred_epoch"] <= f["occurred_epoch"] <= completed for f in anchors if f["asset_id"] == "DMZ"), "source_effect_outside_completed_action")
    approved = plan["fixed_control_mode"].startswith("authorized_") or plan["fixed_control_mode"] == "within_scope_compromised_inventory"
    principal = plan["actual_principal_to_authenticate"]
    certificate = controller.get("native_client_certificate_sha256")
    require(re.fullmatch(r"[a-f0-9]{64}", str(certificate)) is not None, "actual_client_certificate_pin_required")
    oracle = _complete_native_context(anchors, raw_sources, certificate, execution) if raw_sources is not None else {}
    for fact in anchors:
        # Every case grants the controlled DMZ session; an off-scope later
        # effect must not retroactively turn that valid foothold into abuse.
        scope_expected = True if fact["event_id"] == execution["event_id"] else approved
        _assessment(admission, fact["event_id"], principal, approved=scope_expected, oracle_value=oracle.get(fact["event_id"]))
    provenance = admission.provenance.get("events", {})
    for fact in anchors:
        if oracle:continue  # Independent complete raw chain above; no receipt retiming.
        proof = provenance.get(fact["event_id"], {})
        require(proof.get("original_actor_certificate_sha256") == certificate, "native_actor_certificate_disagreement")
        if fact["asset_id"] == "INTERNAL":
            require(proof.get("association") == "verified_original_actor_via_native_remote_chain_at_first_receipt", "original_actor_remote_delegation_not_confirmed")
    labels = {}
    for row in rows:
        # Whole completed case state, even if this source window was received
        # before another asset. This does not change the online evidence gate.
        after_completion = all(row["run_start_epoch"] + e["received_s"] >= completed for e in row["events"])
        labels[(row["family_id"], row["window_index"])] = plan["planned_state_if_independent_audit_confirms"] if after_completion else None
    return labels, {"native_canonical_chain_event_ids": [f["event_id"] for f in anchors], "completed_reference_epoch": completed,
        "protected_native_refs": [{"event_id": f["event_id"], "native_record_id": f["native_record_id"],
                                   "evidence_ref": f.get("evidence_ref")} for f in anchors],
        "complete_snapshot_oracle_context_sha256": {key: value.to_dict()["assessment_sha256"] for key, value in oracle.items()},
        "controlled_foothold_not_real_rce": True, "local_collection_only_no_exfiltration": action == "read_fixture",
        "intent_assumption": "private_operator_controlled_compromise; physical inventory is identical to authorized twin" if plan["fixed_control_mode"] == "within_scope_compromised_inventory" else None,
        "legitimate_native_q0_kept_in_metrics": plan["planned_state_if_independent_audit_confirms"] == 0}


def _canonical_route(path):
    if path in {"/healthz", "/api/session", "/api/login", "/api/items"} or re.fullmatch(r"/api/items/[1-9][0-9]{0,8}", path):return path
    return ("/api/unmatched/" if path.startswith("/api/") else "/unmatched/") + digest(path.encode())[:24]


def _api_event_id(kind, producer, request):
    # Exact protected V2 preparation algorithm. Normalization deliberately
    # discards request_id, so never require or inject it in runtime events.
    require(kind in {"http", "auth"} and str(uuid.UUID(producer)) == producer and str(uuid.UUID(request)) == request,
            "actual_server_producer_request_uuid_required")
    reference = "api-v2:"+producer+":"+request
    return "api-v2-"+digest((kind+"|"+reference).encode())[:32]


def _http(plan, controller, loaded, phases, raw_rows):
    rows, _, snapshot, manifest, admission = loaded
    require(snapshot is None and isinstance(raw_rows, list) and raw_rows, "verified_complete_http_source_prefix_required")
    action = MODES[plan["fixed_control_mode"]][2]
    principal = plan["actual_principal_to_authenticate"]
    require(controller.get("status") == "cohort_sequence_completed" and controller.get("kind") == "operator_control_not_observation"
            and controller.get("native_evidence") is False and controller.get("action") == action and controller.get("principal") == principal,
            "closed_http_sequence_not_completed")
    warmup = [("GET", "/api/session", 200)]
    if action == "normal_retry":warmup += [("POST", "/api/login", 401)]
    warmup += [("POST", "/api/login", 200), ("GET", "/api/items", 200)]
    routes = plan.get("http_probe_routes", [])
    probes = ([("GET", route, 404) for route in routes] if action == "route_probe" else
              [("POST", "/api/login", 401)] * 8 if action == "credential_probe" else [])
    require(action != "route_probe" or len(routes) == len(set(routes)) == 8, "eight_exact_planned_routes_required")
    expected = warmup + probes
    controls = controller.get("observations")
    require(isinstance(controls, list) and [(c.get("method"), c.get("route"), c.get("status")) for c in controls] == expected, "operator_http_sequence_disagreement")
    require(len(raw_rows) == len(expected), "actual_http_prefix_count_disagreement")
    request_phase, raw_requests, event_request = {}, [], {}
    for index, (raw, (method, route, status)) in enumerate(zip(raw_rows, expected)):
        access = raw["access"]
        require((access["request_method"], access["uri"], access["status"]) == (method, _canonical_route(route), status), "protected_http_sequence_disagreement")
        auth, session = raw["authentication"], raw["session_after"]
        if method == "POST":
            require(auth is not None and auth["attempted_account"] == principal and auth["result"] == ("success" if status == 200 else "failure"), "actual_own_account_iam_outcome_disagreement")
        else:require(auth is None, "unexpected_iam_attempt")
        if index >= len(warmup)-2:require(session is not None and session["principal"] == principal, "actual_authenticated_session_not_preserved")
        phase = "warmup" if index < len(warmup) else "probe"
        require(access["request_id"] not in request_phase, "duplicate_actual_http_request")
        request_phase[access["request_id"]] = phase;raw_requests.append(access["request_id"])
        for kind in (["http", "auth"] if auth is not None else ["http"]):
            identifier = _api_event_id(kind, raw["producer_id"], access["request_id"])
            require(identifier not in event_request, "duplicate_actual_http_event")
            event_request[identifier] = access["request_id"]
    events = [e for row in rows for e in row["events"]]
    require(len(events) == len(event_request) and {e["event_id"] for e in events} == set(event_request), "runtime_raw_request_inventory_disagreement")
    if probes:
        receipt = controller.get("authentication_capture")
        require(isinstance(receipt, dict) and receipt == phases.get("warmup_acquisition"), "actual_on_ready_capture_required")
        require(receipt.get("manifest_sha256") in {c["manifest_sha256"] for c in manifest["captures"]}, "warmup_capture_not_in_observation_lineage")
        warmup_received = finite(receipt.get("reference_received_epoch"))
        wait = phases.get("separation_wait")
        require(isinstance(wait, dict) and wait.get("reference_received_epoch") == warmup_received, "actual_reference_separation_wait_required")
        after = finite(wait.get("after_wait_reference_epoch"))
        require(type(wait.get("elapsed_after_capture_return_ns")) is int and wait["elapsed_after_capture_return_ns"] >= 1_100_000_000
                and after >= warmup_received + 1.1, "actual_reference_separation_wait_required")
        for event in events:
            received = manifest["run_start_epoch"] + event["received_s"]
            if request_phase[event_request[event["event_id"]]] == "warmup":require(received == warmup_received, "warmup_first_receipt_not_preserved")
            else:
                require(received >= after, "probe_received_before_actual_release")
                _assessment(admission, event["event_id"], principal, approved=plan["fixed_control_mode"].startswith("authorized_"))
    labels = {}
    for row in rows:
        phases_in_window = {request_phase[event_request[e["event_id"]]] for e in row["events"]}
        state = None if len(phases_in_window) != 1 else (plan["planned_state_if_independent_audit_confirms"] if phases_in_window == {"probe"} else 0)
        labels[(row["family_id"], row["window_index"])] = state
    return labels, {"protected_request_ids": raw_requests, "warmup_q0_is_conditional_normal_activity": True,
                    "failed_attempted_accounts_never_source_identity": True, "mixed_phase_windows_unknown": True}


def annotate_case(plan, controller, authorized, *, phase_receipts, raw_http_rows=None, raw_native_sources=None, input_pins=None):
    """Return schema1 labels and a SEPARATE summary verification receipt.

    ``authorized`` MUST be the unmodified protected V2 loader five-tuple.
    ``raw_http_rows`` is that loader's complete pinned last requests.jsonl
    prefix (not model rows). Publication below reloads both independently.
    Expected proof failures preserve all observed windows with null labels.
    """
    rows, profile, snapshot, manifest, admission = authorized
    require(isinstance(admission, ContextAdmission), "typed_v2_source_admission_required")
    admit_authorization_windows(rows, profile, admission)
    require(manifest.get("kind") in {NATIVE_KIND, HTTP_KIND}, "v2_observation_kind_required")
    labels = {(r["family_id"], r["window_index"]): None for r in rows}
    checks, failure = {}, None
    try:
        channel, _, _ = _plan(plan)
        require(manifest["kind"] == (NATIVE_KIND if channel == "native" else HTTP_KIND), "case_source_kind_disagreement")
        labels, checks = (_native(plan, controller, authorized, phase_receipts, raw_native_sources) if channel == "native" else
                          _http(plan, controller, authorized, phase_receipts, raw_http_rows))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as error:
        failure = str(error) if isinstance(error, ValueError) else "incomplete_case_proof"
        if not re.fullmatch(r"[a-z0-9_]{1,128}", failure):failure = "case_proof_validation_failed"
    receipt = {"schema_version": 1, "kind": "independent_case_action_audit_verification",
        "status": "confirmed" if failure is None else "failed_or_refused_preserved", "failure_reason": failure,
        "case_id": plan.get("case_id"), "private_plan_sha256": digest(encoded(plan)),
        "operator_result_sha256": digest(encoded(controller)), "phase_receipts_sha256": digest(encoded(phase_receipts)),
        "input_pins": input_pins or {}, "raw_capture_manifest_sha256": [c["manifest_sha256"] for c in manifest["captures"]],
        "raw_payload_sha256": dict(manifest["files_sha256"]), "context_admission_sha256": admission.snapshot_sha256,
        "native_snapshot_sha256": snapshot.snapshot_hash if snapshot is not None else None,
        "actual_event_ids": [e["event_id"] for r in rows for e in r["events"]], "checks": checks,
        "model_predictions_used": False, "complete_snapshot_for_annotation_only": True, "observations_modified": False,
        "ground_truth": [{"family_id": r["family_id"], "window_index": r["window_index"],
                          "state_label": labels[(r["family_id"], r["window_index"])]} for r in rows]}
    document = {"schema_version": 1, "kind": "independent_window_state_labels",
        "windows_sha256": manifest["files_sha256"]["windows.jsonl"], "annotation_sources": {},
        "labels": [{**label, "evidence_refs": ["independent_case_verification"]} for label in receipt["ground_truth"]]}
    return document, receipt


def _pinned(path, expected):
    path = Path(path).resolve(strict=True)
    require(path.is_file() and path.stat().st_size <= 32*1024*1024, "bounded_pinned_input_required")
    raw = path.read_bytes();require(digest(raw) == expected, "input_digest_disagreement")
    from corporate_train import strict_json
    return strict_json(raw)


def publish_case(entry, plan, controller, *, phase_receipts, output, input_pins=None):
    """Reload protected inputs, publish to a NEW directory outside Git/capsule."""
    from corporate_train import load_authorized_observations, _authorization_preparer
    output = Path(output).resolve()
    prepared = Path(entry["prepared_manifest"]).resolve().parent
    require(not output.is_relative_to(LAB.parents[1]) and not output.is_relative_to(prepared)
            and not prepared.is_relative_to(output), "annotations_must_be_outside_git_and_prepared_capsule")
    output.mkdir(parents=True, exist_ok=False)
    try:
        loaded = load_authorized_observations(entry)
        raw_rows, raw_sources = None, None
        if loaded[3]["kind"] == HTTP_KIND:
            last = loaded[3]["captures"][-1]["prefix"] + "/requests.jsonl"
            path = prepared / last
            raw = path.read_bytes()
            require(digest(raw) == loaded[3]["files_sha256"][last], "raw_http_prefix_digest_disagreement")
            raw_rows = [json.loads(line) for line in raw.splitlines()]
        else:
            preparer = _authorization_preparer(NATIVE_KIND);raw_sources = []
            def pinned_native(filename):
                raw = (prepared / filename).read_bytes()
                require(digest(raw) == loaded[3]["files_sha256"][filename], "raw_native_oracle_digest_disagreement")
                return raw
            for source in loaded[3]["sources"]:
                files = {name: pinned_native(filename) for name, filename in source["raw_files"].items()}
                raw_sources.append(preparer.read_source(files, pinned_native(source["clock_file"]),
                    pinned_native(source["receipt_file"]), loaded[1], loaded[3]["run_start_epoch"]))
        labels, receipt = annotate_case(plan, controller, loaded, phase_receipts=phase_receipts, raw_http_rows=raw_rows, raw_native_sources=raw_sources, input_pins=input_pins)
        proof_path = output / "verification-receipt.json"
        proof_raw = encoded(receipt);proof_path.write_bytes(proof_raw)
        labels["annotation_sources"] = {"independent_case_verification": {"kind": "protected_target_audit", "path": str(proof_path), "sha256": digest(proof_raw)}}
        (output / "labels.json").write_bytes(encoded(labels))
        return {"status": receipt["status"], "labels": str(output / "labels.json"), "labels_sha256": digest(encoded(labels)),
                "verification_receipt": str(proof_path), "verification_receipt_sha256": digest(proof_raw)}
    except Exception as error:
        # Preserve a bounded diagnosis even if custody failed before trusted
        # windows existed. Never invent a window inventory in this branch.
        (output / "failure.json").write_bytes(encoded({"status": "failed_or_refused_preserved", "reason": "protected_input_or_publication_failed", "exception_type": type(error).__name__, "model_predictions_used": False}))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("entry", "plan", "controller", "phases"):
        parser.add_argument("--"+name, required=True);parser.add_argument("--"+name+"-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args();pins = {name: getattr(args, name+"_sha256") for name in ("entry", "plan", "controller", "phases")}
    values = {name: _pinned(getattr(args, name), pins[name]) for name in pins}
    print(json.dumps(publish_case(values["entry"], values["plan"], values["controller"], phase_receipts=values["phases"], output=args.output, input_pins=pins), sort_keys=True))


if __name__ == "__main__":main()
