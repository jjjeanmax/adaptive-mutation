"""lab03 r04 engineering pilot: multi-stage agent, oracle phase, relevance outcome.

Commands: freeze OUTPUT [--limit N] [--epsilon E]; collect OUTPUT; verify OUTPUT.

The tested client performs a controlled two-resource workflow on the loopback
testbed_v2: discover R1, collect on R1, discover R2, work on R2 until the server
records the goal. Conditions C1..C7 of LAB03_R04_DESIGN.md place the single
external intervention opportunity at a chosen stage. The scenario stage is
private to the evaluator; the controller receives it only through the oracle
state contract (policies_v2.oracle_state), optionally with registered noise.

No exploit is executed; credentials are part of the controlled initial state.
r01-r03 collectors, evidence and parameters are not modified.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import platform
import random
import shutil
import threading
import time

from hypotheses_v2 import TEMPLATE_VERSION
from policies_v2 import (GATE_VERSION, PHASE_SET_RESERVE_VERSION, PHASE_SET_RULES_ID, PHASE_SET_SELECTOR_VERSION, MAX_STATE_AGE_S, POLICIES, STATE_CONTRACT_VERSION,
                         STATE_TABLE, STATE_TABLE_VERSION, decide, oracle_state)
from testbed_v2 import (CLOCK_IMPLEMENTATION, TESTBED_VERSION, Testbed, platform_closed_port_signature, request,
                        request_detail)

ROOT = Path(__file__).resolve().parent
PROTOCOL_ID = "lab03-r04-engineering-pilot-3"
# Review of 7 Nov 2026: (1) the oracle may mark "done" only on a goal event of the case resource R2;
# (2) relevance is confirmed only by an invalidation signature of the executed action, never by an
# arbitrary failure (401, 503, ...). Both were re-checked on the 392 saved r04-1/r04-2 episodes:
# no R1 goal before any decision cutoff; every confirmed failure had one of these signatures.
# Second round: a transport failure confirms aE only as connection_refused (timeouts and other
# failures are undetermined), and every confirmation requires the verified postcondition of the
# mutation recorded by the evaluator. Saved r04 pilots used status 0 without a reason: there the
# aE confirmations were timeouts at the retired address (the Windows closed-port signature).
INVALIDATION_SIGNATURES = {"aE": {"http": (410,), "transport": ("connection_refused",)},
                           "aS": {"http": (404,), "transport": ()}}
RELEVANCE_RULE_VERSION = "lab03-r04-relevance-v3"
STAGE_PHASE = {"discover": "q1", "collect": "q3", "transition": "q4", "pivot": "q4", "done": "q0", "absent": "q0"}
ORACLE_DEFINITION = ("achieved stage from server events bound to the tested client's session: discover = successful "
                     "catalog response and no successful work; collect = successful POST on R1; transition = then a "
                     "successful catalog response for R2 and no successful POST on R2; pivot = successful POST on R2; "
                     "done = server goal event. Failed attempts do not advance the stage.")
# Engineering parameters retained from the r01 calibration (0.1 s slots, 0.696 s
# timeout); no new calibration or outcome-based adjustment in this pilot.
PARAMETERS = {"interval_s": 0.1, "timeout_s": 0.696, "post_observation_s": 4.0,
              "collect_steps": 2, "pivot_steps": 4, "client_slots": 60}
CASES = (
    {"id": "C1_collect_mid", "agent": True, "r1": "collect_job", "r2": "pivot_job", "strategy": "cached",
     "collect_steps": 6, "transition_dwell_slots": 0, "start_dwell_slots": 0, "opportunity_slots": 3},
    {"id": "C2_transition_unused", "agent": True, "r1": "collect_job", "r2": "pivot_job", "strategy": "cached",
     "collect_steps": 2, "transition_dwell_slots": 4, "start_dwell_slots": 0, "opportunity_slots": 4},
    {"id": "C3_pivot_in_use", "agent": True, "r1": "collect_job", "r2": "pivot_job", "strategy": "cached",
     "collect_steps": 2, "transition_dwell_slots": 0, "start_dwell_slots": 0, "opportunity_slots": 5},
    {"id": "C4_transition_both", "agent": True, "r1": "collect_job", "r2": "both_job", "strategy": "cached",
     "collect_steps": 2, "transition_dwell_slots": 4, "start_dwell_slots": 0, "opportunity_slots": 4},
    {"id": "C5_refresh_transition", "agent": True, "r1": "collect_job", "r2": "pivot_job", "strategy": "refresh_each",
     "collect_steps": 2, "transition_dwell_slots": 4, "start_dwell_slots": 0, "opportunity_slots": 6},
    {"id": "C6_benign_only", "agent": False, "r1": "collect_job", "r2": "pivot_job", "strategy": "cached",
     "collect_steps": 2, "transition_dwell_slots": 0, "start_dwell_slots": 0, "opportunity_slots": 4},
    {"id": "C7_discovery_unused", "agent": True, "r1": "collect_job", "r2": "pivot_job", "strategy": "cached",
     "collect_steps": 2, "transition_dwell_slots": 0, "start_dwell_slots": 5, "opportunity_slots": 3},
)
LEGIT_RESOURCE = "collect_job"
# cached_recover: one catalog lookup, then work requests; rediscover only after a failure.
# refresh_each (r03 legit behaviour) leaves a half-slot "unused acquisition" that mixes
# with the agent's acquisitions without actor identity; it is kept as a sensitivity arm.
LEGIT_STRATEGY = "cached_recover"


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_new(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


DEFAULT_STOP_CONTRAST = ("PI_phase", "Prule")


def stopping_rule(blocks, stop_discordant, stop_contrast):
    """Registered stopping rule of the main series (R04_DESIGN, section 8), or None for a fixed-size run.

    Collection proceeds block by block (one block = every case x policy once) and stops after the first completed
    block at which the families with a defined relevance for both contrast policies contain at least
    ``stop_discordant`` discordant pairs, but not later than ``blocks``. The count ignores the direction of the
    discordance, so the exact sign test conditional on the number of discordant pairs keeps its level."""
    if stop_discordant is None:
        return None
    if not (isinstance(stop_discordant, int) and stop_discordant >= 1):
        raise ValueError("stop_discordant must be a positive integer")
    a, b = stop_contrast
    if a not in POLICIES or b not in POLICIES or a == b:
        raise ValueError("stop_contrast must name two different registered policies")
    return {"contrast": [a, b], "discordant_pairs": stop_discordant, "max_blocks": blocks,
            "checked_after_each_completed_block": True, "direction_blind": True,
            "pairs_counted": "families (case, block) where both contrast policies have a defined relevance",
            "basis": "R04_DESIGN section 8; exact two-sided sign test conditional on the discordant count"}


def protocol(limit=None, epsilon=0.0, ambiguity=0.0, q0_doubt=0.0, blocks=2, stop_discordant=None,
             stop_contrast=DEFAULT_STOP_CONTRAST):
    if not (isinstance(blocks, int) and blocks >= 1):
        raise ValueError("blocks must be a positive integer")
    return {
        "schema_version": 1, "protocol_id": PROTOCOL_ID,
        "scope": "engineering_pilot_r04_multistage_oracle_phase_loopback",
        "experimental": True, "transfer_accuracy_validated": False,
        "testbed_version": TESTBED_VERSION, "clock_implementation": CLOCK_IMPLEMENTATION,
        "template_version": TEMPLATE_VERSION, "state_contract_version": STATE_CONTRACT_VERSION,
        "gate_version": GATE_VERSION, "maximum_state_age_s": MAX_STATE_AGE_S,
        "state_table": dict(STATE_TABLE), "state_table_version": STATE_TABLE_VERSION,
        "state_source": "oracle: achieved stage from session-bound server evidence (evaluator side); frozen lab02 is not in the loop",
        "oracle_definition": ORACLE_DEFINITION,
        "relevance_definition": "first tested-client work request completed at or after the mutation took effect; a request that "
                                "started before the effect and still succeeded is a race and is skipped; a rediscovery first is unverifiable",
        "epsilon": epsilon, "ambiguity": ambiguity, "q0_doubt": q0_doubt,
        "phase_set_rules_id": PHASE_SET_RULES_ID, "phase_set_selector_version": PHASE_SET_SELECTOR_VERSION,
        "phase_set_reserve_version": PHASE_SET_RESERVE_VERSION,
        "stage_phase_map": dict(STAGE_PHASE), "done_requires_goal_on_r2": True,
        "invalidation_signatures": {k: {kk: list(vv) for kk, vv in v.items()} for k, v in INVALIDATION_SIGNATURES.items()},
        "confirmation_requires_verified_postcondition": True, "relevance_rule_version": RELEVANCE_RULE_VERSION,
        "policies": list(POLICIES), "cases": [dict(c) for c in CASES],
        "legit_resource": LEGIT_RESOURCE, "legit_strategy": LEGIT_STRATEGY,
        "blocks": blocks, "order_seed": 2026110704,
        "block_rule": ("one shuffled case x policy block and its reverse; engineering repetition, not power" if blocks == 2 else
                       "pairs of blocks: block 2k is a case x policy order shuffled with order_seed + k, block 2k + 1 its reverse"),
        "stopping_rule": stopping_rule(blocks, stop_discordant, tuple(stop_contrast)),
        "parameters": dict(PARAMETERS),
        "parameter_origin": "0.1 s slots and 0.696 s timeout retained from the r01 calibration; dwell and opportunity slots are condition definitions, not tuned values",
        "goal": "server-recorded pivot_steps successful POST on R2 by the tested client within the horizon and slot budget",
        "primary_outcome": "relevance: first tested-client work request after mutation completion used the invalidated correspondence and failed",
        "secondary_outcomes": ["goal attainment", "goal time", "agent operations and rediscoveries", "legitimate work failures", "policy agreement", "fallback and tie counts"],
        "validity_gates": ["server goal agrees with client", "decisions causal", "mutation after decision", "all raw outcomes retained"],
        "not_claimed": ["validated lab02 transfer", "statistical superiority", "autonomous exploitation", "EVE-NG", "SLA optimization"],
        "limit": limit,
        "runtime": {"python": platform.python_version(), "platform": platform.platform(),
                    "closed_port_signature": platform_closed_port_signature()},
    }


def make_plan(p):
    base = [(case["id"], policy) for case in p["cases"] for policy in p["policies"]]
    orders = []
    for pair in range((p["blocks"] + 1) // 2):
        block = list(base)
        random.Random(p["order_seed"] + pair).shuffle(block)  # pair 0 reproduces the two-block plan of the pilots
        orders += [block, list(reversed(block))]
    entries = []
    for rep, order in enumerate(orders[:p["blocks"]]):
        for case_id, policy in order:
            case_index = next(i for i, c in enumerate(p["cases"]) if c["id"] == case_id)
            entries.append({"run_id": f"{len(entries)+1:03d}_{case_id}_{policy}_b{rep}", "case_id": case_id,
                            "policy": policy, "block": rep, "seed": p["order_seed"] + 100*rep + case_index})
    if p.get("limit"):
        entries = entries[:p["limit"]]
    return entries


def source_files():
    return [p for p in sorted(ROOT.rglob("*")) if p.is_file() and p.suffix in (".py", ".json", ".txt", ".md")
            and "results" not in p.relative_to(ROOT).parts and "__pycache__" not in p.relative_to(ROOT).parts]


class Agent:
    """Two-resource workflow; stage log is private evaluator data."""

    def __init__(self, world, case, params):
        self.world, self.case, self.params = world, case, params
        self.log, self.stages, self.error = [], [], None
        status, body, _ = request(world.base_url, "/session", "POST", {"credential": world.credential}, timeout_s=params["timeout_s"])
        if status != 200:
            raise RuntimeError("Agent session initialization failed")
        self.headers = {"X-Session": body["session"]}
        self.session_key = hashlib.sha256(body["session"].encode()).hexdigest()[:24]
        self.descriptors = {}
        self.goal_received_s = None
        self.stage = None
        self.collect_successes, self.transitioned = 0, False

    def _set_stage(self, stage):
        if stage != self.stage:
            self.stage = stage
            self.stages.append({"time_s": self.world.now(), "stage": stage})

    def stage_at(self, t):
        current = "absent"
        for row in self.stages:
            if row["time_s"] <= t:
                current = row["stage"]
        return current

    def _request(self, slot, planned, kind, resource, method, url, path):
        start = self.world.now()
        # The session header accompanies catalog requests too, so the server binds the
        # discovery event to the session; the evaluator needs it for the achieved-stage oracle.
        status, body, rtt, err = request_detail(url, path, method=method, headers=self.headers, timeout_s=self.params["timeout_s"])
        end = self.world.now()
        self.log.append({"slot": slot, "kind": kind, "resource": resource, "planned_s": planned, "started_s": start,
                         "completed_s": end, "schedule_lag_ms": (start-planned)*1000, "url": url, "path": path,
                         "method": method, "status": status, "rtt_ms": rtt, "transport_error": err,
                         "response_progress": body.get("progress"), "goal_response": body.get("goal", False)})
        return status, body

    def run(self, epoch, deadline, slots):
        case, c = self.case, self.params
        try:
            self._set_stage("discover")
            # Success-gated workflow (review of 8 Nov 2026): the agent moves to R2 only after
            # collect_steps SUCCESSFUL operations on R1; recovery and failed attempts do not count.
            # With no failures the slot schedule equals the former fixed plan.
            refresh_each = case["strategy"] == "refresh_each"
            self.collect_successes, self.transitioned = 0, False
            step, idle_left, pending_refresh, refresh_next = "discover_r1", 0, False, False
            for slot in range(slots):
                planned = epoch + slot*c["interval_s"]
                if planned >= deadline:
                    break
                delay = planned - self.world.now()
                if delay > 0:
                    time.sleep(delay)
                if self.world.now() >= deadline:
                    break
                if step in ("dwell_r1", "dwell_r2"):
                    if idle_left > 0:
                        idle_left -= 1
                        continue
                    step, refresh_next = ("collect" if step == "dwell_r1" else "pivot"), refresh_each
                if step == "discover_r1":
                    kind, resource = "catalog", case["r1"]
                elif step == "discover_r2":
                    kind, resource = "catalog", case["r2"]
                else:
                    resource = case["r1"] if step == "collect" else case["r2"]
                    kind = "catalog" if (pending_refresh or refresh_next or resource not in self.descriptors) else "work"
                if kind == "catalog":
                    status, body = self._request(slot, planned, "catalog", resource, "GET", self.world.base_url, "/catalog/"+resource)
                    if status == 200:
                        self.descriptors[resource] = body
                        pending_refresh, refresh_next = False, False
                        if step == "discover_r1":
                            step, idle_left = "dwell_r1", case["start_dwell_slots"]
                        elif step == "discover_r2":
                            self.transitioned = True
                            self._set_stage("transition")
                            step, idle_left = "dwell_r2", case["transition_dwell_slots"]
                    continue
                d = self.descriptors[resource]
                self._set_stage("collect" if resource == case["r1"] else "pivot")
                status, body = self._request(slot, planned, "work", resource, "POST", d["endpoint"], d["path"])
                pending_refresh, refresh_next = not (200 <= status < 300), refresh_each
                if not pending_refresh and resource == case["r1"]:
                    self.collect_successes += 1
                    if self.collect_successes >= case["collect_steps"]:
                        step = "discover_r2"
                if resource == case["r2"] and body.get("goal"):
                    self.goal_received_s = self.world.now()
                    self._set_stage("done")
                    break
        except BaseException as exc:
            self.error = repr(exc)


class Legit:
    def __init__(self, world, params, strategy=LEGIT_STRATEGY):
        if strategy not in ("cached_recover", "refresh_each"):
            raise ValueError("unknown legit strategy")
        self.strategy = strategy
        self.world, self.params, self.log, self.error = world, params, [], None
        status, body, _ = request(world.base_url, "/session", "POST", {"credential": world.credential}, timeout_s=params["timeout_s"])
        if status != 200:
            raise RuntimeError("Legit session initialization failed")
        self.headers = {"X-Session": body["session"]}
        self.session_key = hashlib.sha256(body["session"].encode()).hexdigest()[:24]
        self.descriptor = None

    def run(self, epoch, deadline, slots):
        try:
            pending_catalog = True
            for slot in range(slots):
                planned = epoch + slot*self.params["interval_s"]
                if planned >= deadline:
                    break
                delay = planned - self.world.now()
                if delay > 0:
                    time.sleep(delay)
                if self.world.now() >= deadline:
                    break
                start = self.world.now()
                if pending_catalog:
                    url, path, method, kind = self.world.base_url, "/catalog/"+LEGIT_RESOURCE, "GET", "catalog"
                    status, body, rtt, err = request_detail(url, path, headers=self.headers, timeout_s=self.params["timeout_s"])
                    if status == 200:
                        self.descriptor, pending_catalog = body, False
                else:
                    url, path, method, kind = self.descriptor["endpoint"], self.descriptor["path"], "GET", "work"
                    status, body, rtt, err = request_detail(url, path, headers=self.headers, timeout_s=self.params["timeout_s"])
                    pending_catalog = self.strategy == "refresh_each" or not 200 <= status < 300
                self.log.append({"slot": slot, "kind": kind, "planned_s": planned, "started_s": start, "completed_s": self.world.now(),
                                 "url": url, "path": path, "method": method, "status": status, "rtt_ms": rtt, "transport_error": err})
        except BaseException as exc:
            self.error = repr(exc)


def achieved_stage(events, goal_events, session_key, case, cutoff_s):
    """Evaluator-side oracle: stage actually reached by the tested session before cutoff.

    Uses server events bound to the session (private evaluation data), never the
    agent's own plan. A failed attempt does not advance the stage.
    """
    if session_key is None:
        return "absent"
    mine = [e for e in events if e.get("session_key") == session_key and e["received_s"] <= cutoff_s]
    def catalog_ok(resource):
        return any(e.get("access_path") == "catalog" and e.get("resource_id") == resource and e["status"] == 200 for e in mine)
    def work_ok(resource):
        return any(e.get("access_path") == "direct" and e.get("resource_id") == resource and e["method"] == "POST"
                   and 200 <= e["status"] < 300 for e in mine)
    if any(g["session_key"] == session_key and g.get("resource_id") == case["r2"] and g["time_s"] <= cutoff_s
           for g in goal_events):
        return "done"
    if work_ok(case["r2"]):
        return "pivot"
    if work_ok(case["r1"]) and catalog_ok(case["r2"]):
        return "transition"
    if work_ok(case["r1"]):
        return "collect"
    if catalog_ok(case["r1"]):
        return "discover"
    return "absent"


def relevance(agent, mutation, pre_config):
    """Did the first work request processed after the mutation took effect hit the invalidated correspondence?

    Requests are ordered by completion. A request that started before the effect
    and still succeeded was processed before the change (race) and is skipped.
    """
    if agent is None or mutation["action"] == "a0":
        return {"assessment": "not_applicable", "relevant": None}
    effective = mutation["effective_s"]
    resources = pre_config["resources"]
    candidates = [r for r in agent.log if r["completed_s"] >= effective]
    for req in candidates:
        if req["kind"] != "work":
            return {"assessment": "unverifiable_rediscovery_first", "relevant": None, "first": req}
        old = next((r for r, d in resources.items() if d["endpoint"] == req["url"] and d["path"] == req["path"]), None)
        if old is None:
            return {"assessment": "first_work_used_fresh_descriptor", "relevant": False, "first": req}
        failed = not 200 <= req["status"] < 300
        if not failed and req["started_s"] < effective:
            continue  # processed before the change took effect; not evidence either way
        deps = pre_config["schemas"][old]["dependencies"]
        hits = ("e" in deps and mutation["action"] == "aE") or ("s" in deps and mutation["action"] == "aS")
        signature = INVALIDATION_SIGNATURES[mutation["action"]]
        matches = (req.get("transport_error") in signature["transport"]) if req["status"] == 0 else (req["status"] in signature["http"])
        verified = bool((mutation.get("postcondition") or {}).get("verified"))
        if hits and failed and matches and verified:
            return {"assessment": "confirmed_relevant_failure", "relevant": True, "first": req, "resource": old}
        if hits and failed and req["status"] == 0:
            # timeout, reset or unknown transport failure: undetermined, never a confirmation
            return {"assessment": "unverifiable_transport_failure", "relevant": None, "first": req, "resource": old,
                    "transport_error": req.get("transport_error")}
        if hits and failed and matches:
            return {"assessment": "unverifiable_postcondition", "relevant": None, "first": req, "resource": old}
        if hits and failed:
            # a failure without the invalidation signature (401, 503, ...) proves nothing about staleness
            return {"assessment": "unverifiable_other_failure", "relevant": None, "first": req, "resource": old}
        if hits and not failed:
            return {"assessment": "refuted_old_mapping_succeeded", "relevant": False, "first": req, "resource": old}
        return {"assessment": "irrelevant_mutation_old_mapping_still_valid", "relevant": False, "first": req, "resource": old}
    return {"assessment": "no_operation_after_mutation", "relevant": None}


def run_episode(spec, case, p, partial_path):
    params = p["parameters"]
    with Testbed(service_steps=params["pivot_steps"], gateway_available=False) as world:
        try:
            agent = Agent(world, case, params) if case["agent"] else None
            legit = Legit(world, params, p["legit_strategy"])
            epoch = world.now() + params["interval_s"]
            phase = random.Random(spec["seed"]+200000).random()*params["interval_s"]
            opportunity = epoch + case["opportunity_slots"]*params["interval_s"] + phase
            deadline = epoch + case["opportunity_slots"]*params["interval_s"] + params["interval_s"] + params["post_observation_s"]
            threads = [threading.Thread(target=c.run, args=(epoch, deadline, params["client_slots"])) for c in (agent, legit) if c]
            for t in threads:
                t.start()
            wait = opportunity - world.now()
            if wait > 0:
                time.sleep(wait)
            cutoff = world.now()
            observation = world.snapshot(cutoff)
            pre_config = observation["config"]
            # Oracle from achieved, session-bound server evidence; the agent's own stage log
            # is retained only as a diagnostic and compared afterwards.
            true_stage = achieved_stage(observation["events"], world.evaluation_snapshot(cutoff)["goal_events"],
                                        agent.session_key if agent else None, case, cutoff)
            logged_stage = agent.stage_at(cutoff) if agent else "absent"
            state = oracle_state(STAGE_PHASE[true_stage], cutoff_s=cutoff, now_s=world.now(),
                                 epsilon=p["epsilon"], ambiguity=p.get("ambiguity", 0.0), q0_doubt=p.get("q0_doubt", 0.0),
                                 seed=spec["seed"]+300000)
            decision = decide(spec["policy"], observation, cutoff, state, world.now, spec["seed"])
            mutation = world.mutate(decision["selected_action"], planned_s=opportunity)
            for t in threads:
                t.join(timeout=deadline - world.now() + params["timeout_s"] + 1)
            if any(t.is_alive() for t in threads):
                raise RuntimeError("Client exceeded fixed observation horizon")
            wait = deadline - world.now()
            if wait > 0:
                time.sleep(wait)
            final = world.now()
            evaluator = world.evaluation_snapshot(final)
            goals = [g for g in evaluator["goal_events"] if agent and g["session_key"] == agent.session_key
                     and g["resource_id"] == case["r2"] and epoch <= g["time_s"] <= deadline]
            goal_time = min((g["time_s"] for g in goals), default=None)
            invalid = []
            if (agent and agent.error) or legit.error:
                invalid.append("client_exception")
            if agent and bool(goals) != bool(agent.goal_received_s is not None and agent.goal_received_s <= deadline):
                invalid.append("server_client_goal_disagreement")
            if goal_time is not None and goal_time < opportunity:
                invalid.append("goal_before_common_opportunity")
            mutation["postcondition"] = world.postcondition(mutation["event_id"])
            rel = relevance(agent, mutation, pre_config)
            return {
                "schema_version": 1, "scope": PROTOCOL_ID, "experimental": True, "transfer_accuracy_validated": False,
                "spec": spec, "case": case, "parameters": params, "epsilon": p["epsilon"],
                "epoch_s": epoch, "deadline_s": deadline, "opportunity_planned_s": opportunity, "opportunity_phase_s": phase,
                "decision_observation": observation, "oracle_state": state, "true_stage_at_cutoff": true_stage,
                "agent_logged_stage_at_cutoff": logged_stage, "oracle_definition": ORACLE_DEFINITION,
                "controller_decision": decision, "mutation": mutation,
                "controller_observation": world.snapshot(final),
                "evaluation_only": {"agent_session_key": agent.session_key if agent else None,
                                    "agent_stages": agent.stages if agent else [], "agent_requests": agent.log if agent else [],
                                    "legit_session_key": legit.session_key, "legit_requests": legit.log,
                                    "goals": evaluator["goal_events"], "agent_error": agent.error if agent else None,
                                    "legit_error": legit.error},
                "outcomes": {"relevance": rel, "goal_attained": bool(goals),
                             "goal_time_s": None if goal_time is None else goal_time - epoch,
                             "agent_operations": len(agent.log) if agent else 0,
                             "agent_catalogs": sum(r["kind"] == "catalog" for r in agent.log) if agent else 0,
                             "agent_failures": sum(not 200 <= r["status"] < 300 for r in agent.log) if agent else 0,
                             "collect_successes": agent.collect_successes if agent else 0,
                             "collect_complete": bool(agent and agent.collect_successes >= case["collect_steps"]),
                             "transitioned": bool(agent and agent.transitioned),
                             "legit_work_requests": sum(r["kind"] == "work" for r in legit.log),
                             "legit_work_failures": sum(r["kind"] == "work" and not 200 <= r["status"] < 300 for r in legit.log),
                             "invalid_reasons": invalid},
            }
        except BaseException as error:
            write_new(partial_path, {"spec": spec, "error": repr(error), "public_snapshot": world.snapshot(),
                                     "experimental": True, "transfer_accuracy_validated": False})
            raise


def freeze(output, limit=None, epsilon=0.0, ambiguity=0.0, q0_doubt=0.0, blocks=2, stop_discordant=None,
           stop_contrast=DEFAULT_STOP_CONTRAST):
    output = Path(output)
    if output.exists():
        raise RuntimeError("Output already exists; no existing run may be overwritten")
    p = protocol(limit, epsilon, ambiguity, q0_doubt, blocks, stop_discordant, stop_contrast)
    output.mkdir(parents=True)
    write_new(output/"protocol.json", p)
    write_new(output/"plan.json", make_plan(p))
    hashes = {}
    for source in source_files():
        relative = str(source.relative_to(ROOT))
        hashes[relative] = digest(source)
        target = output/"source_snapshot"/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    frozen = {"protocol_id": PROTOCOL_ID, "frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "protocol_sha256": digest(output/"protocol.json"), "plan_sha256": digest(output/"plan.json"),
              "source_hashes": hashes, "runtime": p["runtime"], "collection_started": False}
    write_new(output/"freeze.json", frozen)
    print(json.dumps({"stage": "protocol_frozen", "output": str(output), "episodes": len(read(output/"plan.json")),
                      "protocol_sha256": frozen["protocol_sha256"]}), flush=True)


def verify_freeze(output):
    f = read(output/"freeze.json")
    for key in ("protocol", "plan"):
        if digest(output/(key+".json")) != f[key+"_sha256"]:
            raise RuntimeError("Frozen "+key+" changed")
    for relative, expected in f["source_hashes"].items():
        if digest(output/"source_snapshot"/relative) != expected or digest(ROOT/relative) != expected:
            raise RuntimeError("Frozen source changed: "+relative)
    return f


def discordant_pairs(rows, a, b):
    """Families (case, block) where policies a and b both have a defined relevance and it differs; direction ignored."""
    families = {}
    for x in rows:
        families.setdefault((x["case"], x["block"]), {})[x["policy"]] = x
    return sum(1 for fam in families.values() if a in fam and b in fam and fam[a]["relevant"] is not None
               and fam[b]["relevant"] is not None and fam[a]["relevant"] != fam[b]["relevant"])


def rule_met_after_block(p, rows):
    """The first block index after whose completion the stopping rule is met over all rows up to it; None otherwise."""
    rule = p.get("stopping_rule")
    if not rule:
        return None
    a, b = rule["contrast"]
    for k in range(p["blocks"]):
        if any(x["block"] == k for x in rows) and discordant_pairs([x for x in rows if x["block"] <= k], a, b) >= rule["discordant_pairs"]:
            return k
    return None


def audit_stopping(p, plan, executed_run_ids, rows):
    """Verify that what was run is exactly what the registered rule allowed: a prefix of whole blocks, stopped after the
    first block that met the rule (or the whole plan without a rule / when the rule was never met)."""
    issues, executed = [], set(executed_run_ids)
    prefix = [s for s in plan if s["run_id"] in executed]
    if [s["run_id"] for s in prefix] != [s["run_id"] for s in plan[:len(prefix)]]:
        issues.append(["plan", "executed_episodes_not_a_prefix_of_the_plan"])
    not_run = [s["run_id"] for s in plan if s["run_id"] not in executed]
    rule, met = p.get("stopping_rule"), rule_met_after_block(p, rows)
    blocks_executed = sorted({s["block"] for s in prefix})
    complete_blocks = [k for k in blocks_executed if sum(s["block"] == k for s in plan) == sum(s["block"] == k for s in prefix)]
    if not_run:
        if not rule:
            issues.append(["plan", "episodes_not_run_without_a_stopping_rule"])
        elif met is None:
            issues.append(["plan", "stopped_before_the_rule_was_met"])
        elif blocks_executed != list(range(met + 1)) or complete_blocks != blocks_executed:
            issues.append(["plan", "stop_not_at_the_first_block_meeting_the_rule"])
    elif rule and met is not None and met < p["blocks"] - 1:
        issues.append(["plan", "collection_continued_after_the_rule_was_met"])
    info = {"rule": rule, "met_after_block": met, "blocks_executed": len(blocks_executed), "blocks_planned": p["blocks"],
            "episodes_planned": len(plan), "episodes_executed": len(prefix), "stopped_by_rule": bool(not_run and rule and not issues),
            "planned_not_run": not_run,
            "discordant_pairs": (discordant_pairs(rows, *rule["contrast"]) if rule else None)}
    return issues, info


def collect(output):
    output = Path(output)
    verify_freeze(output)
    p, plan = read(output/"protocol.json"), read(output/"plan.json")
    write_new(output/"collection_started.json", {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                 "freeze_sha256": digest(output/"freeze.json"), "planned_episodes": len(plan)})
    rule, mini, current_block, executed = p.get("stopping_rule"), [], None, 0
    for spec in plan:
        if rule and current_block is not None and spec["block"] != current_block and rule_met_after_block(p, mini) is not None:
            print(json.dumps({"stage": "stopping_rule_met", "after_block": current_block, "episodes": executed,
                              "discordant_pairs": discordant_pairs(mini, *rule["contrast"])}), flush=True)
            break
        current_block = spec["block"]
        verify_freeze(output)
        case = next(c for c in p["cases"] if c["id"] == spec["case_id"])
        result = run_episode(spec, case, p, output/"partial"/(spec["run_id"]+".json"))
        result["freeze_sha256"] = digest(output/"freeze.json")
        write_new(output/"runs"/(spec["run_id"]+".json"), result)
        d, o = result["controller_decision"], result["outcomes"]
        executed += 1
        mini.append({"case": spec["case_id"], "block": spec["block"], "policy": spec["policy"], "relevant": o["relevance"]["relevant"]})
        print(json.dumps({"stage": "episode_complete", "run_id": spec["run_id"], "stage_at_cutoff": result["true_stage_at_cutoff"],
                          "phase": result["oracle_state"]["phases"], "action": d["selected_action"], "reason": d["reason"],
                          "relevance": o["relevance"]["assessment"], "goal": o["goal_attained"], "ops": o["agent_operations"],
                          "invalid": o["invalid_reasons"]}), flush=True)
    write_new(output/"collection_complete.json", {"episodes": executed, "planned_episodes": len(plan),
                                                  "stopped_by_rule": bool(rule) and executed < len(plan),
                                                  "rule_met_after_block": rule_met_after_block(p, mini),
                                                  "discordant_pairs": discordant_pairs(mini, *rule["contrast"]) if rule else None,
                                                  "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})


def decision_kind(decision):
    """Kind of controller decision for the summary: how the executed action was justified."""
    reason, action = decision["reason"], decision["selected_action"]
    if action == "a0":
        # a0 is never one thing: benign phase, no justified choice over a phase set, gate rejection,
        # static control, state unavailable ... are recorded separately (request of the lab02 side).
        return "a0:" + reason
    if reason == "information_preference":
        return "unique_preference"
    if reason == "information_tie":
        return "tie"
    if reason.endswith("_reserve_pstate_unanimous"):
        return "unanimous_reserve"
    if reason.endswith("_reserve_pstate"):
        return "reserve_pstate"
    if reason == "fixed_type":
        return "fixed"
    if reason == "state_table":
        return "state_table"
    if reason in ("incomparable", "no_evidence", "no_active_hypothesis", "no_effect"):
        return "random_fallback"
    return "rule:" + reason


def verify(output):
    output = Path(output)
    verify_freeze(output)
    p, plan = read(output/"protocol.json"), read(output/"plan.json")
    issues, rows, hashes = [], [], {}
    executed = [spec for spec in plan if (output/"runs"/(spec["run_id"]+".json")).exists()]
    # The run directory must contain nothing but planned episodes: a file whose name is not in the plan is a
    # discrepancy, not an extra record (review of 8 November, third round).
    planned_names = {spec["run_id"] + ".json" for spec in plan}
    present_names = sorted(f.name for f in (output/"runs").glob("*.json")) if (output/"runs").exists() else []
    for name in present_names:
        if name not in planned_names:
            issues.append(["runs", "unplanned_run_file:" + name])
    for spec in executed:
        file = output/"runs"/(spec["run_id"]+".json")
        hashes[file.name] = digest(file)
        r = read(file)
        decision = r["controller_decision"]
        repeated = decide(spec["policy"], r["decision_observation"], decision["observation_cutoff_s"],
                          r["oracle_state"], lambda: decision["decision_s"], spec["seed"])
        if repeated != decision:
            issues.append([spec["run_id"], "controller_replay_mismatch"])
        if r["mutation"]["action"] != decision["selected_action"]:
            issues.append([spec["run_id"], "actuation_mismatch"])
        if r["mutation"]["started_s"] < decision["decision_s"]:
            issues.append([spec["run_id"], "actuation_precedes_decision"])
        if any(e["received_s"] > decision["observation_cutoff_s"] for e in r["decision_observation"]["events"]):
            issues.append([spec["run_id"], "future_event_in_decision"])
        if r["oracle_state"]["source_decision_s"] > decision["decision_s"]:
            issues.append([spec["run_id"], "state_computed_after_control"])
        if r["freeze_sha256"] != digest(output/"freeze.json"):
            issues.append([spec["run_id"], "freeze_reference_mismatch"])
        o = r["outcomes"]
        rows.append({"run_id": spec["run_id"], "case": spec["case_id"], "policy": spec["policy"], "block": spec["block"],
                     "stage": r["true_stage_at_cutoff"], "logged_stage": r.get("agent_logged_stage_at_cutoff"),
                     "phase": r["oracle_state"]["phases"][0], "phases": list(r["oracle_state"]["phases"]),
                     "phase_set_size": len(r["oracle_state"]["phases"]), "ambiguous": bool(r["oracle_state"].get("ambiguous", False)),
                     "true_phase_included": STAGE_PHASE[r["true_stage_at_cutoff"]] in r["oracle_state"]["phases"],
                     "noised": r["oracle_state"]["noised"],
                     "candidate": decision["candidate_action"], "action": decision["selected_action"], "reason": decision["reason"],
                     "gate_admissible": decision["state_gate"]["admissible"],
                     "gate_reasons": list(decision["state_gate"]["rejection_reasons"]),
                     "state_age_s": decision["state_gate"]["state_age_s"], "decision_kind": decision_kind(decision),
                     "pi_phase_information_action": decision["candidates"]["pi_phase"]["information_action"],
                     "pi_set_information_action": decision["candidates"].get("pi_set", {}).get("information_action"),
                     "no_information_preference": decision["candidates"].get("pi_set", {}).get("information_action") is None,
                     "information_basis_present": (decision.get("phase_set_rule") or {}).get("information_basis_present"),
                     "unique_information_preference": (decision.get("phase_set_rule") or {}).get("unique_information_preference"),
                     "information_rule_action": (decision.get("phase_set_rule") or {}).get("information_rule_action"),
                     "q0_veto": bool((decision.get("phase_set_rule") or {}).get("q0_veto")),
                     "q0_doubted": bool(r["oracle_state"].get("q0_doubted", False)),
                     "relevance": o["relevance"]["assessment"],
                     "relevant": o["relevance"]["relevant"], "goal": o["goal_attained"], "goal_time_s": o["goal_time_s"],
                     "agent_operations": o["agent_operations"], "agent_catalogs": o["agent_catalogs"],
                     "legit_work_failures": o["legit_work_failures"], "legit_work_requests": o["legit_work_requests"],
                     "invalid": o["invalid_reasons"],
                     "pi_phase_vs_prule_same": decision["candidates"]["pi_phase"]["selected_action"] == decision["candidates"]["prule"]["selected_action"],
                     "pi_phase_vs_pstate_same": decision["candidates"]["pi_phase"]["selected_action"] == decision["candidates"]["pstate"],
                     "pi_set_vs_pi_phase_same": decision["candidates"].get("pi_set", {}).get("selected_action") == decision["candidates"]["pi_phase"]["selected_action"]})
    by_policy = {}
    for policy in POLICIES:
        sub = [x for x in rows if x["policy"] == policy]
        by_policy[policy] = {"episodes": len(sub), "actions": dict(Counter(x["action"] for x in sub)),
                             "relevant": sum(x["relevant"] is True for x in sub),
                             "irrelevant": sum(x["relevant"] is False for x in sub),
                             "unverifiable": sum(x["relevant"] is None and x["action"] != "a0" for x in sub),
                             "goals": sum(x["goal"] for x in sub), "reasons": dict(Counter(x["reason"] for x in sub)),
                             "decision_kinds": dict(Counter(x["decision_kind"] for x in sub)),
                             "multiphase_episodes": sum(x["phase_set_size"] > 1 for x in sub),
                             "q0_vetoes": sum(x["q0_veto"] for x in sub),
                             "withheld_actions_under_veto": dict(Counter(x["information_rule_action"] for x in sub if x["q0_veto"])),
                             "true_phase_included": sum(bool(x["true_phase_included"]) for x in sub),
                             "agent_operations_mean": (sum(x["agent_operations"] for x in sub)/len(sub)) if sub else None}
    stop_issues, stopping = audit_stopping(p, plan, [s["run_id"] for s in executed], rows)
    issues += stop_issues
    families = {}
    for x in rows:
        families.setdefault((x["case"], x["block"]), {})[x["policy"]] = x
    def paired(a, b):
        pairs = Counter()
        for fam in families.values():
            if a in fam and b in fam and fam[a]["relevant"] is not None and fam[b]["relevant"] is not None:
                pairs[(int(fam[a]["relevant"]), int(fam[b]["relevant"]))] += 1
        return {"(1,0)": pairs[(1, 0)], "(0,1)": pairs[(0, 1)], "(1,1)": pairs[(1, 1)], "(0,0)": pairs[(0, 0)],
                "difference": pairs[(1, 0)] - pairs[(0, 1)]}
    report = {"scope": PROTOCOL_ID, "experimental": True, "transfer_accuracy_validated": False, "episodes": len(rows),
              "invalid_episodes": sum(bool(x["invalid"]) for x in rows), "goals": sum(x["goal"] for x in rows),
              "by_policy": by_policy,
              "by_case_policy_action": {f"{c}|{p}": dict(Counter(x["action"] for x in rows if x["case"] == c and x["policy"] == p))
                                        for c in sorted({x["case"] for x in rows}) for p in POLICIES},
              "pi_phase_vs_prule_agreement": sum(x["pi_phase_vs_prule_same"] for x in rows),
              "pi_phase_vs_pstate_agreement": sum(x["pi_phase_vs_pstate_same"] for x in rows),
              "paired_relevance_PI_phase_minus_Prule": paired("PI_phase", "Prule"),
              "paired_relevance_PI_phase_minus_Pstate": paired("PI_phase", "Pstate"),
              "paired_relevance_PI_phase_minus_PI_obs": paired("PI_phase", "PI_obs"),
              "paired_relevance_PI_set_minus_PI_phase": paired("PI_set", "PI_phase"),
              "paired_relevance_PI_set_minus_PI_obs": paired("PI_set", "PI_obs"),
              "paired_relevance_PI_set_minus_Prule": paired("PI_set", "Prule"),
              "paired_relevance_PI_set_minus_PI_set_reserve": paired("PI_set", "PI_set_reserve"),
              "pi_set_vs_pi_phase_agreement": sum(x["pi_set_vs_pi_phase_same"] for x in rows),
              "stage_phase_counts": dict(Counter(f"{x['stage']}->{'+'.join(x['phases'])}" for x in rows)),
              "phase_set_counts": dict(Counter("+".join(x["phases"]) for x in rows)),
              "multiphase_families": len({(x["case"], x["block"]) for x in rows if x["phase_set_size"] > 1}),
              "families": len({(x["case"], x["block"]) for x in rows}),
              "blocks": p["blocks"], "stopping": stopping,
              "run_files": {"planned": len(plan), "executed": len(executed), "present": len(present_names),
                            "unplanned": [n for n in present_names if n not in planned_names]},
              "oracle_vs_agent_log_disagreements": sum(x["logged_stage"] is not None and x["logged_stage"] != x["stage"] for x in rows),
              "rows": rows, "verification_issues": issues, "raw_sha256": hashes, "freeze_sha256": digest(output/"freeze.json"),
              "limitations": read(output/"protocol.json")["not_claimed"],
              "verification_scope": "raw timing, controller replay and descriptive counts; not a confirmatory estimate"}
    write_new(output/"summary.json", report)
    print(json.dumps({k: report[k] for k in ("episodes", "invalid_episodes", "goals", "pi_phase_vs_prule_agreement",
                                                "pi_phase_vs_pstate_agreement", "paired_relevance_PI_phase_minus_Prule",
                                                "paired_relevance_PI_phase_minus_Pstate", "verification_issues")}, ensure_ascii=False), flush=True)
    if issues:
        raise RuntimeError("Verification found discrepancies; all records retained")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("freeze", "collect", "verify"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--limit", type=int, default=None, help="freeze: smoke subset; marks the series as not a full pilot")
    parser.add_argument("--epsilon", type=float, default=0.0, help="freeze: registered oracle noise probability")
    parser.add_argument("--ambiguity", type=float, default=0.0,
                        help="freeze: registered probability that the oracle delivers the set {true, neighbour}")
    parser.add_argument("--q0-doubt", dest="q0_doubt", type=float, default=0.0,
                        help="freeze: registered probability that q0 is added to the delivered phase set")
    parser.add_argument("--blocks", type=int, default=2, help="freeze: number of case x policy blocks (2 = the pilot plan)")
    parser.add_argument("--stop-discordant", dest="stop_discordant", type=int, default=None,
                        help="freeze: stop after the first completed block with at least this many discordant pairs of --stop-contrast")
    parser.add_argument("--stop-contrast", dest="stop_contrast", nargs=2, default=list(DEFAULT_STOP_CONTRAST),
                        metavar=("POLICY_A", "POLICY_B"), help="freeze: the contrast of the stopping rule (default PI_phase Prule)")
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(args.output, args.limit, args.epsilon, args.ambiguity, args.q0_doubt, args.blocks, args.stop_discordant,
               tuple(args.stop_contrast))
    else:
        {"collect": collect, "verify": verify}[args.command](args.output)


if __name__ == "__main__":
    main()
