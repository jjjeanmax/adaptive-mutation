"""Versioned entity features: route templates and separate observed object IDs.

Inputs remain genuine sealed V3 causal windows. The unchanged V3 projector
checks their source, chronology, exposure and bounded history. This module adds
numeric proposals only; resource fixtures, client arms, private roles and state
labels are not model inputs. Original source records are never rewritten.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
V3 = HERE.parent / "corporate-services-v3"
if str(V3) not in sys.path:sys.path.insert(0, str(V3))
import causal_features_v3 as original
from causal_windows_v3 import CausalWindowV3
import api_session_history_v4 as session_history

KIND = "causal_observed_feature_proposal_v4"
SCHEMA = "causal-source-observation-template-object-numeric-v4"
MIN_DISTRIBUTION_SUPPORT = original.MIN_DISTRIBUTION_SUPPORT
SOURCE_KINDS = dict(original.SOURCE_KINDS)
ITEM_TEMPLATE = "/api/items/{object_id}"
ITEM = re.compile(r"/api/items/([1-9][0-9]{0,8})\Z")
EXTRA = ("http_status_401_fraction", "http_status_403_fraction", "http_status_404_fraction",
         "object_entropy_bits", "short_object_diversity", "short_new_object_count",
         "long_object_diversity", "long_new_object_count", "latest_evidence_age_s",
         "latest_evidence_age_upper_s", "oldest_evidence_age_s",
         "mean_source_proof_delay_s", "latest_proof_age_s")
NATIVE_EFFECT_NAMES = ("native_observed_parent_connection_count","native_observed_child_open_count",
    "native_observed_linked_child_chain_count","native_observed_inventory_after_child_open_count",
    "native_observed_collection_after_child_open_count")
FEATURE_NAMES = original.FEATURE_NAMES + EXTRA + session_history.NAMES + NATIVE_EFFECT_NAMES
_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_ORIGINAL_SHA = "720b8566a76f66dafd4e84d54a746c781f59bbbfe3d9f5ffe4abe22b914f0ed3"
_SESSION_HISTORY_SHA = "d694e575d8a5930a5b7cf7bd4b395657838ca0cccf3255d54d8fb4d10399861e"
_SOURCE_EFFECT_SHA = "2b65d50cd98540fd402d83eabf7f13adde955d0a46a76db18583367d57b06df5"


def dependencies_unchanged():
    return (Path(original.__file__).resolve() == V3 / "causal_features_v3.py" and
        hashlib.sha256((V3 / "causal_features_v3.py").read_bytes()).hexdigest() == _ORIGINAL_SHA and
        Path(session_history.__file__).resolve() == HERE / "api_session_history_v4.py" and
        hashlib.sha256((HERE / "api_session_history_v4.py").read_bytes()).hexdigest() == _SESSION_HISTORY_SHA and
        hashlib.sha256((HERE / "source_effects_v4.py").read_bytes()).hexdigest() == _SOURCE_EFFECT_SHA)


class FeatureProjectionError(ValueError):
    def __init__(self, reason):self.reason = reason;super().__init__(reason)


def need(value, reason):
    if not value:raise FeatureProjectionError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


def route_tokens(route):
    """Only the API's explicit canonical numeric item grammar is templated."""
    need(type(route) is str and route.startswith("/") and 0 < len(route) <= 4096,
         "bounded_observed_API_route_required")
    match = ITEM.fullmatch(route)
    return (ITEM_TEMPLATE, match.group(1)) if match else (route, None)


class CausalFeaturesV4:
    __slots__ = ("_raw", "_sha", "_token")
    def __init__(self, value, *, _authority=None):
        need(_authority is _TOKEN, "sealed_V4_feature_factory_required")
        raw = canonical(value)
        object.__setattr__(self, "_raw", raw)
        object.__setattr__(self, "_sha", hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, "_token", _TOKEN)
    def __setattr__(self, name, value):raise AttributeError("sealed V4 feature proposal is immutable")
    def authorized_record(self):
        need(self._token is _TOKEN and hashlib.sha256(self._raw).hexdigest() == self._sha,
             "V4_feature_proposal_modified")
        need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == _MODULE_SHA and dependencies_unchanged(),
             "feature_implementation_changed_after_import")
        return json.loads(self._raw)


class CausalFeatureProjectorV4:
    def __init__(self, *, api_history=None, native_effect_history=None, **options):
        need(dependencies_unchanged(),
             "frozen_V3_feature_dependency_changed")
        self._base = original.CausalFeatureProjectorV3(**options)
        need(api_history is None or type(api_history)is session_history.ObservedAPIHistoryV4,
             "typed_observed_API_history_required")
        self._api_history = api_history
        if native_effect_history is not None:
            from source_effects_v4 import SourceEffectHistoryV4
            need(type(native_effect_history)is SourceEffectHistoryV4,"typed_observed_source_effect_history_required")
        self._native_effect_history = native_effect_history
        self._states = {}
        self._halted = False

    def project(self, window):
        need(not self._halted, "V4_feature_projection_halted")
        need(type(window) is CausalWindowV3, "exact_sealed_causal_window_required")
        try:
            proposal = self._base.project(window)
            if proposal is None:return None
            p, w = proposal.authorized_record(), window.as_record()
            values = dict(p["numeric_features"])
            values.update({name: None for name in EXTRA+session_history.NAMES+NATIVE_EFFECT_NAMES})
            if self._native_effect_history is not None:
                effect_context=self._native_effect_history.assess(window)
                need(effect_context["source_window_id"]==w["window_id"]and
                     effect_context["source_window_canonical_sha256"]==sha(w),"source_effect_feature_window_pair_mismatch")
                values.update(effect_context["numeric_features"])
            event_times = p["timing"]["event_times"]
            latest = max(event_times, key=lambda item:item["occurred_epoch"])
            decision = w["scheduled_decision_epoch"]
            values.update(latest_evidence_age_s=decision-latest["occurred_epoch"],
                latest_evidence_age_upper_s=decision-latest["occurred_interval_lower_epoch"],
                oldest_evidence_age_s=decision-min(item["occurred_epoch"] for item in event_times),
                mean_source_proof_delay_s=sum(item["proof_complete_epoch"]-item["occurred_epoch"]
                    for item in event_times)/len(event_times),
                latest_proof_age_s=decision-max(item["proof_complete_epoch"] for item in event_times))
            identity = original._identity(w)
            next_history = None
            if identity[3] == "api":
                if self._api_history is not None:
                    context = self._api_history.context_for(window).record()
                    need(context["window_id"] == w["window_id"] and
                         context["window_canonical_sha256"] == sha(w), "API_history_window_pair_mismatch")
                    values.update(context["numeric_features"])
                observations = []
                for envelope in w["activity"]:
                    observed, _ = original._source_observation(envelope, w)
                    template, object_id = route_tokens(observed["route"])
                    observations.append({"occurred_epoch": observed["occurred_epoch"],
                        "template": template, "object": object_id, "status": observed["status"]})
                templates = [v["template"] for v in observations]
                objects = [v["object"] for v in observations if v["object"] is not None]
                values["observed_route_diversity"] = float(len(set(templates)))
                values["route_entropy_bits"] = original.entropy(templates)
                values["object_entropy_bits"] = original.entropy(objects)
                for code in (401, 403, 404):
                    values[f"http_status_{code}_fraction"] = sum(v["status"] == code for v in observations)/len(observations)
                decision = w["scheduled_decision_epoch"]
                before = [v for v in self._states.get(identity, []) if v["occurred_epoch"] > decision-self._base.long]
                current = [v for v in observations if v["occurred_epoch"] > decision-self._base.long]
                next_history = before + current
                for prefix, horizon in (("short", self._base.short), ("long", self._base.long)):
                    old = [v for v in before if v["occurred_epoch"] > decision-horizon]
                    added = [v for v in current if v["occurred_epoch"] > decision-horizon]
                    prior_routes, new_routes = ({v["template"] for v in part} for part in (old, added))
                    prior_objects, new_objects = ({v["object"] for v in part if v["object"] is not None} for part in (old, added))
                    values[prefix+"_route_diversity"] = float(len(prior_routes | new_routes))
                    values[prefix+"_new_route_count"] = float(len(new_routes-prior_routes))
                    values[prefix+"_object_diversity"] = float(len(prior_objects | new_objects))
                    values[prefix+"_new_object_count"] = float(len(new_objects-prior_objects))
            need(set(values) == set(FEATURE_NAMES) and all(v is None or
                 type(v) in (int, float) and math.isfinite(v) for v in values.values()),
                 "closed_finite_V4_feature_registry_required")
            p.pop("feature_id")
            p.update(schema_version=4, kind=KIND, feature_schema=SCHEMA,
                feature_module_sha256=_MODULE_SHA, base_V3_feature_module_sha256=_ORIGINAL_SHA,
                base_V3_feature_id=proposal.authorized_record()["feature_id"],
                numeric_features=values, availability={name:float(value is not None) for name,value in values.items()},
                tokenization={"route_semantics":"canonical_numeric_item_template_other_routes_unchanged",
                    "item_template":ITEM_TEMPLATE, "object_semantics":"explicit_numeric_observed_ID_separate_from_template",
                    "original_source_records_modified":False, "fixture_arm_or_manifest_used_as_feature":False})
            p["count_domains"]["observed_route_diversity"] = "Distinct canonical API route templates; object ID diversity remains separate."
            p["feature_id"] = sha(p)
            sealed = CausalFeaturesV4(p, _authority=_TOKEN)
            if next_history is not None:
                # Match the unchanged base bounds and occurrence-based expiry.
                namespace, decision = identity[:3], w["scheduled_decision_epoch"]
                self._states = {key:[v for v in events if key[:3] != namespace or
                    v["occurred_epoch"] > decision-self._base.long] for key,events in self._states.items()}
                self._states[identity] = next_history
            return sealed
        except Exception as error:
            self._halted = True
            if isinstance(error, original.FeatureProjectionError):
                raise FeatureProjectionError(error.reason) from error
            raise

    def diagnostics(self):
        return {**self._base.diagnostics(), "feature_version":4,
                "template_history_entities":len(self._states), "halted":self._halted}
