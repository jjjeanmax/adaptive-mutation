"""R08 bounded event history. This module does not assign states or prove identity.

The adapter must independently admit entity correlation, coverage and original
event/first-receipt timestamps. ``coverage`` attests the interval since the last
call: observed, healthy_idle (no events), or unobserved/partially observed.
Events are never retimed or inserted into an earlier prediction. Horizons use
occurrence time among facts actually received by the current decision time.
"""
from __future__ import annotations

import heapq
import math

COVERAGE_STATES = frozenset({"observed", "healthy_idle", "unobserved"})
HISTORY_FEATURE_NAMES = tuple(prefix+"_"+suffix for prefix in ("short", "long") for suffix in
    ("event_count", "prior_event_count", "route_diversity", "target_diversity", "new_route_count", "new_target_count"))


def finite_time(value, name="time"):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(name + " must be finite and nonnegative")
    return float(value)


def coverage_state(value):
    if not isinstance(value, str) or value not in COVERAGE_STATES:
        raise ValueError("independently supplied explicit coverage required")
    return value


def history_policy(value):
    value = value.get("history_policy", value) if isinstance(value, dict) else value
    names = {"short_horizon_s", "long_horizon_s", "unobserved_reset_gap_s", "max_events_per_entity", "max_entities", "max_total_events"}
    if not isinstance(value, dict) or not names <= set(value):raise ValueError("complete history policy required")
    result = {key: value[key] for key in names}
    for key in ("short_horizon_s", "long_horizon_s", "unobserved_reset_gap_s"):
        if finite_time(result[key], key) <= 0:raise ValueError("positive history durations required")
    if result["short_horizon_s"] > result["long_horizon_s"]:raise ValueError("short history exceeds long horizon")
    for key in ("max_events_per_entity", "max_entities", "max_total_events"):
        if type(result[key]) is not int or result[key] <= 0:raise ValueError("positive integer memory bounds required")
    if result["max_events_per_entity"] > result["max_total_events"]:raise ValueError("entity bound exceeds total bound")
    return result


class ElapsedHistory:
    """Call once per entity/receipt watermark; equal-watermark events are a batch.

    Only the bounded minimal event projection is stored. Independent ingress
    remains responsible for authentic stable IDs: changing an expired event's
    first receipt is not an admissible way to make it a new event.
    """
    def __init__(self, policy):
        self.policy = history_policy(policy)
        self._entities, self._ids, self._expiry = {}, {}, []
        self._serial, self._watermark = 0, None

    @staticmethod
    def _result(value):
        return {**value, "diagnostics": {key: item for key, item in value.items() if key != "features"}}

    @staticmethod
    def _key(value):
        if not isinstance(value, str) or not 0 < len(value) <= 512:raise ValueError("bounded admitted entity key required")
        return value

    @staticmethod
    def _event(event, cutoff):
        if not isinstance(event, dict):raise ValueError("event object required")
        result = {}
        for key, limit in (("event_id", 256), ("source", 64), ("operation", 128)):
            value = event.get(key)
            if not isinstance(value, str) or not 0 < len(value) <= limit:raise ValueError("bounded original event identity/source/operation required")
            result[key] = value
        for key, limit in (("route", 1024), ("target", 512)):
            value = event.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > limit):raise ValueError("history text bound exceeded")
            result[key] = value
        result["occurred_s"] = finite_time(event.get("occurred_s"), "original occurrence")
        result["received_s"] = finite_time(event.get("received_s"), "original first receipt")
        if not result["occurred_s"] <= result["received_s"] <= cutoff:raise ValueError("future/retimed observation refused")
        return result

    def _remove_events(self, key):
        entity = self._entities[key]
        for identifier in entity["events"]:self._ids.pop(identifier, None)
        entity["events"].clear()

    def _expire(self, cutoff):
        limit = cutoff - self.policy["long_horizon_s"]
        count = 0
        while self._expiry and self._expiry[0][0] <= limit:
            _, serial, key, identifier = heapq.heappop(self._expiry)
            if self._ids.get(identifier) == (key, serial):
                self._ids.pop(identifier);self._entities[key]["events"].pop(identifier);count += 1
        for key in list(self._entities):
            entity = self._entities[key]
            if not entity["events"] and entity["last_time"] < limit:del self._entities[key]
        self._compact()
        return count

    def _compact(self):
        # Resets leave heap tombstones. Rebuild before they can grow without a
        # bound even when an entity repeatedly disappears and returns.
        if len(self._expiry) > max(16, 2 * len(self._ids)):
            self._expiry = [(event["occurred_s"], serial, key, identifier)
                for key, entity in self._entities.items() for identifier, (serial, event) in entity["events"].items()]
            heapq.heapify(self._expiry)

    def reset(self, entity_key, *, reason="clock_domain_changed"):
        key = self._key(entity_key)
        if reason not in {"clock_domain_changed", "verified_session_changed", "explicit_episode_boundary"}:raise ValueError("explicit reset reason required")
        if key in self._entities:
            self._remove_events(key);del self._entities[key];self._compact()
        return {"status": "history_reset", "reason": reason, "state_claimed": False}

    def reset_all(self, *, reason="clock_domain_changed"):
        if reason not in {"clock_domain_changed", "explicit_episode_boundary"}:raise ValueError("explicit global clock/episode reset required")
        self._entities.clear();self._ids.clear();self._expiry.clear();self._watermark = None

    def observe(self, record, *, decision_time_s, coverage):
        if not isinstance(record, dict):raise ValueError("admitted history record required")
        key = self._key(record.get("family_id"));cutoff = finite_time(decision_time_s, "decision time");coverage = coverage_state(coverage)
        if self._watermark is not None and cutoff < self._watermark:raise ValueError("out-of-order decision clock; explicitly reset a changed clock domain")
        old = self._entities.get(key)
        if old is not None and cutoff <= old["last_time"]:raise ValueError("entity receipt watermark must strictly advance; batch equal receipts")
        supplied = record.get("events")
        if not isinstance(supplied, list):raise ValueError("bounded event batch required")
        if len(supplied) > self.policy["max_events_per_entity"]:
            return self._result({"status": "refused_capacity", "accepted": False, "features": None,
                "reason": "max_events_per_entity", "coverage": coverage, "decision_time_s": cutoff, "state_claimed": False})
        if coverage == "healthy_idle" and supplied:raise ValueError("healthy idle cannot contain observed events")
        if coverage == "observed" and not supplied:raise ValueError("no events alone cannot establish observed healthy idle")
        events = [self._event(event, cutoff) for event in supplied]
        identifiers = [event["event_id"] for event in events]
        if len(set(identifiers)) != len(identifiers) or any(identifier in self._ids for identifier in identifiers):raise ValueError("duplicate original event refused")
        if old is not None and any(event["received_s"] <= old["last_time"] for event in events):raise ValueError("past receipt cannot backfill entity history")
        previous = old
        expired = self._expire(cutoff);old = self._entities.get(key)
        gap = None if previous is None else cutoff - previous["last_time"]
        missing_since = ((previous["unobserved_since"] if previous and previous["unobserved_since"] is not None else previous["last_time"] if previous else cutoff)
                         if coverage == "unobserved" else None)
        reset = coverage == "unobserved" and cutoff - missing_since >= self.policy["unobserved_reset_gap_s"]
        prior_events = [] if old is None or reset else [value[1] for value in old["events"].values()]
        eligible = [event for event in events if event["occurred_s"] > cutoff - self.policy["long_horizon_s"]]
        removed_on_reset = len(old["events"]) if old and reset else 0
        reason = None
        if old is None and len(self._entities) >= self.policy["max_entities"]:reason = "max_entities"
        elif len(prior_events) + len(eligible) > self.policy["max_events_per_entity"]:reason = "max_events_per_entity"
        elif len(self._ids) - removed_on_reset + len(eligible) > self.policy["max_total_events"]:reason = "max_total_events"
        if reason:
            return self._result({"status": "refused_capacity", "accepted": False, "features": None, "reason": reason,
                    "coverage": coverage, "decision_time_s": cutoff, "state_claimed": False})
        if old is None:
            old = {"last_time": cutoff, "unobserved_since": None, "events": {}};self._entities[key] = old
        if reset:self._remove_events(key)
        features = {}
        for label, horizon in (("short", self.policy["short_horizon_s"]), ("long", self.policy["long_horizon_s"])):
            before = [event for event in prior_events if event["occurred_s"] > cutoff - horizon]
            current = [event for event in eligible if event["occurred_s"] > cutoff - horizon]
            routes = {e["route"] for e in before if e["route"] is not None};targets = {e["target"] for e in before if e["target"] is not None}
            new_routes = {e["route"] for e in current if e["route"] is not None};new_targets = {e["target"] for e in current if e["target"] is not None}
            features.update({label+"_event_count": len(before)+len(current), label+"_prior_event_count": len(before),
                label+"_route_diversity": len(routes|new_routes), label+"_target_diversity": len(targets|new_targets),
                label+"_new_route_count": len(new_routes-routes), label+"_new_target_count": len(new_targets-targets)})
        for event in eligible:
            self._serial += 1;identifier = event["event_id"];old["events"][identifier] = (self._serial, event)
            self._ids[identifier] = (key, self._serial);heapq.heappush(self._expiry, (event["occurred_s"], self._serial, key, identifier))
        old.update(last_time=cutoff, unobserved_since=missing_since);self._watermark = cutoff;self._compact()
        return self._result({"status": "history_updated", "accepted": True, "features": features, "coverage": coverage,
            "decision_time_s": cutoff, "elapsed_since_previous_s": gap, "unobserved_reset": reset,
            "expired_event_count": expired, "received_outside_long_horizon": len(events)-len(eligible),
            "retained_events": len(old["events"]), "total_retained_events": len(self._ids), "state_claimed": False})

    def snapshot(self, entity_key):
        """Detached minimal facts for audit; original event times are preserved."""
        entity = self._entities.get(self._key(entity_key))
        if entity is None:return []
        return [dict(event) for _, event in sorted(entity["events"].values(), key=lambda value: (value[1]["received_s"], value[1]["occurred_s"], value[1]["event_id"]))]
