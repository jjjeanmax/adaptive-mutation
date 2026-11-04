"""Opt-in observational counts; no traffic, state labels or benchmark data."""
import copy
import hashlib
import json
import unittest
from unittest.mock import patch

import numpy as np

from anomaly_model import RobustAnomalyModel
import r07_features as features
from r07_models import X


LEGACY_TUPLES_SHA256 = "c849d514afece9e14b66f7343a7e0b99eb40bc177f484e35e5d03ec4e0002bb1"
PAIRS = (("endpoint", "execution_context"), ("endpoint", "discovery_action"),
         ("endpoint", "remote_connection"), ("auth", "remote_session_open"),
         ("endpoint", "collection_action"))


def event(index, source, operation, *, base=0., **extra):
    return {"event_id": "actual-observation-"+str(index), "source": source,
            "operation": operation, "result": "success", "target": "protected-service",
            "occurred_s": base+.01*index, "received_s": base+.01*index+.005, **extra}


def record(events, *, family="observed-session", index=0):
    return {"family_id": family, "window_index": index, "events": events}


class CorporateNativeFeatureTests(unittest.TestCase):
    def test_separate_schema_preserves_every_legacy_tuple_and_its_order(self):
        original = {"P1": features.P1, "P2_BASE": features.P2_BASE, "P2": features.P2, "P3": features.P3}
        self.assertEqual(hashlib.sha256(json.dumps(original, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), LEGACY_TUPLES_SHA256)
        self.assertEqual(features.CORPORATE_FEATURE_SCHEMA_ID, "corporate-native-counts-v1")
        self.assertIs(features.CORPORATE_FEATURE_SETS["P1"], features.P1)
        self.assertEqual(features.CORPORATE_FEATURE_SETS["P2"], features.P2+features.CORPORATE_NATIVE_COUNT_FEATURES)
        self.assertEqual(features.CORPORATE_FEATURE_SETS["P3"], features.P3+features.CORPORATE_NATIVE_COUNT_FEATURES)
        self.assertEqual(features.CORPORATE_P2_BASE, features.P2_BASE+features.CORPORATE_NATIVE_COUNT_FEATURES)
        self.assertEqual(len(features.CORPORATE_NATIVE_COUNT_FEATURES), 5)

    def test_counts_use_normalized_source_and_operation_not_outcome_or_flags(self):
        events = [event(i, source, operation) for i, (source, operation) in enumerate(PAIRS)]
        events += [event(6, "endpoint", "execution_context", result="failure"),
                   event(7, "auth", "remote_session_open", result="failure"),
                   event(8, "auth", "execution_context", verified=True),
                   event(9, "endpoint", "remote_session_open", verified=True),
                   event(10, "http", "collection_action", verified=True),
                   event(11, "endpoint", "remote_authentication", verified=True)]
        # A repeated stable observation with the same receipt is normalized away.
        events.append(copy.deepcopy(events[0]))
        values = features.vectorize_records([record(events)])[0][1]
        self.assertEqual([values[name] for name in features.CORPORATE_NATIVE_COUNT_FEATURES], [2, 1, 1, 2, 1])
        altered = copy.deepcopy(events)
        for item in altered:
            item.update(result="other-result", verified=False,
                        native_record_id="different-id", process_ref="different-process", control_id="operator-only")
        again = features.vectorize_records([record(altered)])[0][1]
        self.assertEqual([again[name] for name in features.CORPORATE_NATIVE_COUNT_FEATURES], [2, 1, 1, 2, 1])

    def test_no_identifiers_or_truth_are_feature_columns(self):
        events = [event(i, *pair) for i, pair in enumerate(PAIRS)]
        first = features.vectorize_records([record(events)])
        renamed = copy.deepcopy(events)
        for item in renamed:
            item["event_id"] = "renamed-"+item["event_id"]
            item.update(native_record_id="different-native-id", process_ref="different-process", control_id="not-a-feature")
        second = features.vectorize_records([{**record(renamed, family="another-observed-session"), "state_label": 1}])
        for cols in features.CORPORATE_FEATURE_SETS.values():np.testing.assert_array_equal(X(first, cols), X(second, cols))
        self.assertFalse(any(any(word in name for word in ("scenario", "label", "control", "native_record", "process_ref")) for name in features.CORPORATE_NATIVE_COUNT_FEATURES))
        # Existing M0 normalization rejects raw GT-bearing observations instead
        # of letting their claimed states or scenario strings become counts.
        poisoned = [{**item, "scenario": "not-observed", "q_true": 5} for item in events]
        rejected = features.vectorize_records([record(poisoned)])[0][1]
        self.assertEqual(rejected["event_count"], 0)
        self.assertTrue(all(rejected[name] == 0 for name in features.CORPORATE_NATIVE_COUNT_FEATURES))

    def test_added_counts_leave_old_X_and_old_anomaly_exactly_unchanged(self):
        records = [record([event(j, *pair, base=float(i)) for j, pair in enumerate(PAIRS)], index=i) for i in range(5)]
        with patch.object(features, "_corporate_counts", return_value={}):baseline = features.vectorize_records(copy.deepcopy(records))
        expanded = features.vectorize_records(copy.deepcopy(records))
        old_anomaly = RobustAnomalyModel(features.P2_BASE).fit([row for _, row in baseline], [0]*5)
        for (_, before), (_, after) in zip(baseline, expanded):
            before["anomaly_score"] = old_anomaly.score_one(before)["anomaly_score"]
            after["anomaly_score"] = old_anomaly.score_one(after)["anomaly_score"]
        for cols in (features.P1, features.P2, features.P3):np.testing.assert_array_equal(X(baseline, cols), X(expanded, cols))

    def test_typed_endpoint_actions_are_distinguishable_only_in_opt_in_columns(self):
        operations = ("execution_context", "discovery_action", "remote_connection", "collection_action")
        rows = features.vectorize_records([record([event(0, "endpoint", operation)], family="independent-"+str(i))
                                           for i, operation in enumerate(operations)])
        legacy = X(rows, features.P2)
        for row in legacy[1:]:np.testing.assert_array_equal(row, legacy[0])
        corporate = X(rows, features.CORPORATE_FEATURE_SETS["P2"])
        self.assertEqual(len({tuple(row) for row in corporate}), len(operations))


if __name__ == "__main__":unittest.main()
