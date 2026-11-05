"""Artificial unit fixtures only; no measured corporate fit or quality claims."""
import copy
import json
import unittest

from contextual_baseline import ContextualBaselineModel, MODEL_KIND


PROTOCOL = "eaf2f7501566ca99eafcd7d04b3fd0f4098d7680746b9a7ef913def49a0d6798"


def policy(**changes):
    result = {"fixture": True, "min_windows": 3, "min_sessions": 2, "min_captures": 2,
              "threshold": 3.5, "deviation_clip": 14,
              "scale_fallback": ["mad", "iqr", "parent", "feature_floor"],
              "automatic_updates": False, "feature_floor_by_name": {"count": 1.}}
    result.update(changes)
    return result


def context(service="api", interaction="request", role="employee"):
    return {"service_class": service, "interaction_class": interaction, "principal_role": role}


def dataset(values, contexts=None, labels=None, *, same_session=False, same_capture=False):
    n = len(values)
    return ([{"count": value} for value in values],
            contexts if contexts is not None else [context() for _ in values],
            labels if labels is not None else [0] * n,
            [{"sample_id": "sample-" + str(i),
              "session_id": "one" if same_session else "session-" + str(i),
              "capture_id": "one" if same_capture else "capture-" + str(i % 3)} for i in range(n)])


def fit(data, settings=None):
    return ContextualBaselineModel(["count"], settings or policy(), protocol_sha256=PROTOCOL).fit(
        *data, provenance={"kind": "artificial_independently_labeled_unit_fixture"})


class ContextualBaselineTests(unittest.TestCase):
    def test_separate_service_norms_do_not_mix_and_retain_global_comparator(self):
        values = [1] * 4 + [100] * 4
        contexts = [context("web")] * 4 + [context("database")] * 4
        model = fit(dataset(values, contexts))
        for service, value in (("web", 1), ("database", 100)):
            result = model.score_one({"count": value}, context(service))
            self.assertEqual(result["anomaly_score"], 0)
            self.assertTrue(result["domain_supported"])
            self.assertFalse(result["fallback_used"])
            self.assertEqual(result["selected_profile"]["values"]["service_class"], service)
        self.assertTrue(model.score_one({"count": 1000}, context("web"))["anomalous"])
        # The frozen parent-before-floor policy can inherit global heterogeneity.
        # Preserve that diagnostic rather than promising all local changes alert.
        moderate = model.score_one({"count": 100}, context("web"))
        self.assertEqual(moderate["constant_violations"], ["count"])
        self.assertEqual(moderate["scale_sources"], {"count": "parent"})

    def test_sparse_role_uses_parent_with_support_reason(self):
        data = dataset([2, 2, 2, 2], [context(role="tester")] + [context()] * 3)
        model = fit(data)
        result = model.score_one({"count": 2}, context(role="tester"))
        self.assertEqual(result["selected_profile"]["dimensions"], ["service_class", "interaction_class"])
        self.assertEqual(result["support_windows"], 4)
        self.assertFalse(result["domain_supported"])
        self.assertFalse(result["context_novelty"])
        self.assertIn("insufficient_context_profile_support", result["reasons"])
        self.assertEqual([x["status"] for x in result["fallback_path"]], ["insufficient_support", "selected"])

    def test_new_interaction_and_service_select_expected_broader_profiles(self):
        model = fit(dataset([1, 2, 3, 4]))
        service = model.score_one({"count": 2}, context(interaction="new-operation"))
        self.assertEqual(service["selected_profile"]["dimensions"], ["service_class"])
        global_result = model.score_one({"count": 2}, context(service="new-service"))
        self.assertEqual(global_result["selected_profile"]["dimensions"], [])
        self.assertEqual(global_result["context_status"], "novel_context")
        self.assertTrue(global_result["context_novelty"])
        self.assertFalse(global_result["domain_supported"])
        self.assertIn("unseen_context_fallback_does_not_establish_domain_support", global_result["reasons"])

    def test_missing_role_does_not_create_authenticated_or_normal_identity(self):
        model = fit(dataset([1, 1, 1, 1]))
        result = model.score_one({"count": 1}, context(role=None))
        self.assertEqual(result["context_status"], "missing_context")
        self.assertEqual(result["missing_context_dimensions"], ["principal_role"])
        self.assertFalse(result["domain_supported"])
        self.assertTrue(result["baseline_available"])
        self.assertEqual(result["selected_profile"]["dimensions"], ["service_class", "interaction_class"])
        result = model.score_one({"count": 1}, context(service=None, interaction="unknown", role="unknown"))
        self.assertEqual(result["selected_profile"]["dimensions"], [])
        self.assertEqual(len(result["missing_context_dimensions"]), 3)

    def test_correlated_windows_cannot_satisfy_independent_support(self):
        for kwargs, field in (({"same_session": True}, "support_sessions"),
                              ({"same_capture": True}, "support_captures")):
            with self.subTest(kwargs=kwargs):
                model = fit(dataset([0] * 20, **kwargs))
                result = model.score_one({"count": 0}, context())
                self.assertFalse(result["baseline_available"])
                self.assertIsNone(result["anomaly_score"])
                self.assertIsNone(result["anomalous"])
                self.assertEqual(result[field], 0)  # no selected profile
                self.assertIn("no_eligible_normal_baseline", result["reasons"])
                self.assertEqual(result["fallback_path"][-1]["support"][field.removeprefix("support_")], 1)

    def test_duplicate_sample_ids_are_rejected_even_for_excluded_rows(self):
        data = dataset([0, 0, 0, 500], labels=[0, 0, 0, None])
        data[3][3]["sample_id"] = data[3][0]["sample_id"]
        with self.assertRaisesRegex(ValueError, "duplicate_sample_id"):
            fit(data)

    def test_unlabeled_and_attack_rows_never_enter_normal_statistics(self):
        model = fit(dataset([2, 2, 2, 999, 1000], labels=[0, 0, 0, None, 3]))
        result = model.score_one({"count": 2}, context())
        self.assertEqual(result["anomaly_score"], 0)
        self.assertEqual(result["support_windows"], 3)
        meta = model.to_dict()["fit_metadata"]
        self.assertEqual(meta["normal_windows"], 3)
        self.assertEqual(meta["excluded_unlabeled_windows"], 1)
        self.assertEqual(meta["excluded_labeled_non_normal_windows"], 1)
        unavailable = fit(dataset([1, 2, 3], labels=[None, 1, 5])).score_one({"count": 1}, context())
        self.assertFalse(unavailable["baseline_available"])

    def test_production_minima_keep_current_small_cohort_unavailable(self):
        production = policy(fixture=False, min_windows=30, min_sessions=10, min_captures=3)
        model = fit(dataset([0] * 18), production)
        self.assertFalse(model.score_one({"count": 0}, context())["baseline_available"])
        for change in ({"min_windows": 29}, {"min_sessions": 9}, {"min_captures": 2}):
            bad = dict(production, **change)
            with self.assertRaisesRegex(ValueError, "insufficient_frozen_support_policy"):
                ContextualBaselineModel(["count"], bad, protocol_sha256=PROTOCOL)

    def test_mad_then_iqr_then_parent_then_explicit_floor(self):
        mad = fit(dataset([0, 1, 2, 3, 4]))
        self.assertEqual(mad.score_one({"count": 2}, context())["scale_sources"], {"count": "mad"})
        iqr = fit(dataset([0, 0, 0, 2, 4]))
        self.assertEqual(iqr.score_one({"count": 0}, context())["scale_sources"], {"count": "iqr"})
        parent = fit(dataset([0] * 5 + [10, 20, 30, 40, 50], [context(role="tester")] * 5 + [context()] * 5))
        self.assertEqual(parent.score_one({"count": 0}, context(role="tester"))["scale_sources"], {"count": "parent"})
        floor = fit(dataset([0, 0, 0, 0]))
        global_profile = next(p for p in floor.to_dict()["profiles"] if not p["dimensions"])
        self.assertEqual(global_profile["scale_sources"], ["feature_floor"])
        self.assertEqual(global_profile["scale"], [1.])
        result = floor.score_one({"count": 1}, context())
        self.assertEqual(result["feature_deviations"]["count"], 1.)
        self.assertEqual(result["constant_violations"], ["count"])
        self.assertFalse(result["anomalous"])
        self.assertEqual(floor.score_one({"count": 1000}, context())["anomaly_score"], 14.)

    def test_scale_floor_uses_registry_mapping_without_guessing_name_units(self):
        settings = policy(feature_floor_by_name={"opaque-feature": .05})
        model = ContextualBaselineModel(["opaque-feature"], settings, protocol_sha256=PROTOCOL)
        data = dataset([0, 0, 0])
        model.fit([{"opaque-feature": 0}] * 3, *data[1:], provenance={"fixture": True})
        self.assertAlmostEqual(model.score_one({"opaque-feature": .05}, context())["anomaly_score"], 1.)
        for floors in ({}, {"count": 1, "extra": 1}, {"count": 0}, {"count": True}):
            with self.assertRaises(ValueError):
                ContextualBaselineModel(["count"], policy(feature_floor_by_name=floors), protocol_sha256=PROTOCOL)

    def test_partition_provenance_strict_labels_and_features(self):
        data = dataset([0, 0, 0])
        for partition in ("validation", "calibration", "policy", "test", "TRAIN"):
            with self.assertRaisesRegex(ValueError, "baseline_fit_requires_train"):
                ContextualBaselineModel(["count"], policy(), protocol_sha256=PROTOCOL).fit(*data, partition=partition, provenance={"fixture": True})
        with self.assertRaisesRegex(ValueError, "independent_normal_provenance_required"):
            ContextualBaselineModel(["count"], policy(), protocol_sha256=PROTOCOL).fit(*data)
        for label in (False, True, -1, 6, 0., "0"):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "labels_must"):
                fit(dataset([0, 0, 0], labels=[label, 0, 0]))
        for value in (True, "1", float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                fit(dataset([value, 0, 0]))

    def test_extra_context_flags_cannot_establish_normality_or_permission(self):
        data = dataset([0, 0, 0])
        data[1][0] = dict(context(), approved_QA=True)
        with self.assertRaisesRegex(ValueError, "exact_enrolled_dimensions"):
            fit(data)
        for bad in (dict(context(), principal_role=True), dict(context(), interaction_class=None)):
            with self.assertRaisesRegex(ValueError, "invalid_context_value"):
                fit(dataset([0, 0, 0], contexts=[bad] * 3))

    def test_scoring_and_external_mutations_cannot_update_model(self):
        settings = policy()
        data = dataset([0, 0, 0])
        provenance = {"fixture": True, "nested": {"pin": "before"}}
        model = ContextualBaselineModel(["count"], settings, protocol_sha256=PROTOCOL).fit(*data, provenance=provenance)
        original = model.to_dict()
        settings["feature_floor_by_name"]["count"] = 9000
        provenance["nested"]["pin"] = "after"
        exposed = model.policy
        exposed["threshold"] = -1
        for value in (0, 10, 100):
            model.score_one({"count": value}, context())
        self.assertEqual(model.to_dict(), original)
        with self.assertRaisesRegex(RuntimeError, "already_fitted"):
            model.fit(*data, provenance={"fixture": True})

    def test_serialization_preserves_scores_profiles_provenance_and_protocol(self):
        for labels in ([0] * 4, [None, 1, 4, 5]):
            model = fit(dataset([1, 2, 3, 4], labels=labels))
            artifact = json.loads(json.dumps(model.to_dict()))
            self.assertEqual(artifact["kind"], MODEL_KIND)
            self.assertEqual(artifact["protocol_sha256"], PROTOCOL)
            restored = ContextualBaselineModel.from_dict(artifact)
            self.assertEqual(restored.to_dict(), model.to_dict())
            self.assertEqual(restored.score_one({"count": 11}, context()), model.score_one({"count": 11}, context()))
            artifact["policy"]["threshold"] = 10000
            self.assertNotEqual(restored.policy["threshold"], artifact["policy"]["threshold"])

    def test_artifact_rejects_unknown_fields_forged_support_and_invalid_statistics(self):
        original = fit(dataset([0, 0, 0, 0])).to_dict()
        changes = [lambda d: d.update(schema_version=True), lambda d: d.update(unknown=True),
                   lambda d: d["profiles"][0]["support"].update(sessions=100),
                   lambda d: d["profiles"][0].update(eligible=False),
                   lambda d: d["profiles"][0].update(scale=[0]),
                   lambda d: d["profiles"][0].update(scale=[float("nan")]),
                   lambda d: d["profiles"][0].update(scale_sources=["parent"]),
                   lambda d: d["profiles"][0]["support"].update(sessions=0),
                   lambda d: d.update(feature_names="count"),
                   lambda d: d["profiles"].append(copy.deepcopy(d["profiles"][0])),
                   lambda d: d["fit_metadata"].update(partition="test"),
                   lambda d: d["fit_metadata"].update(normal_windows=999),
                   lambda d: d["profiles"].pop(0)]
        for change in changes:
            with self.subTest(change=change):
                bad = copy.deepcopy(original)
                change(bad)
                with self.assertRaises(ValueError):
                    ContextualBaselineModel.from_dict(bad)

    def test_malformed_configuration_group_ids_and_lengths_refuse(self):
        for change in ({"automatic_updates": True}, {"deviation_clip": 10},
                       {"threshold": True}, {"threshold": float("inf")},
                       {"scale_fallback": ["mad", "feature_floor"]},
                       {"floors": "not-a-mapping"}, {"unreviewed_policy": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ContextualBaselineModel(["count"], policy(**change), protocol_sha256=PROTOCOL)
        with self.assertRaises(ValueError):
            ContextualBaselineModel("count", policy(), protocol_sha256=PROTOCOL)
        with self.assertRaises(ValueError):
            ContextualBaselineModel(["count"], policy(), protocol_sha256="unpinned")
        for group in ({"sample_id": "x", "session_id": "s"},
                      {"sample_id": "x", "session_id": "", "capture_id": "c"},
                      {"sample_id": "x", "session_id": "s", "capture_id": "c", "q": 0}):
            data = dataset([0, 0, 0])
            data[3][0] = group
            with self.assertRaises(ValueError):
                fit(data)
        data = dataset([0, 0, 0])
        data[2].pop()
        with self.assertRaisesRegex(ValueError, "length_mismatch"):
            fit(data)

    def test_identical_observables_have_identical_scores_regardless_of_control_story(self):
        model = fit(dataset([0, 1, 2, 3]))
        approved = model.score_one({"count": 2}, context(role="tester"))
        compromised_same_action = model.score_one({"count": 2}, context(role="tester"))
        self.assertEqual(approved, compromised_same_action)
        self.assertNotIn("state", approved)
        self.assertNotIn("authorized", approved)


if __name__ == "__main__":
    unittest.main()
