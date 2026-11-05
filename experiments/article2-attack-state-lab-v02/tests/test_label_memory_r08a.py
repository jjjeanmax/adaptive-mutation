"""Receipt-memory numerical/software fixtures; no new measured quality.

Kernel-generated labels test computation only. Pinned-provenance fixtures test
conditional byte-binding, not real oracle admission or corporate performance.
"""
import copy
import json
import math
import unittest
from unittest.mock import patch

import numpy as np

import label_memory_r08a as memory

MODEL = "c"*64
REFERENCE = [1/6]*6


def stream(name, samples):
    return {"stream_id": name, "entity_id": "entity:"+name, "scope_id": "protected-service",
            "episode_id": "episode:"+name, "clock_id": "original-reference-clock",
            "dependence_groups": {kind: [kind+":"+name] for kind in ("capture", "session", "identity", "campaign")},
            "samples": [{"original_receipt_s": float(t), "state_label": q, "discontinuity": gap}
                        for t, q, gap in samples]}


def generated(*, independent_labels=False, scale=1.):
    rng = np.random.default_rng(93215)
    pi = np.array([.4, .2, .15, .1, .08, .07])
    result = []
    for i in range(40):
        state = int(rng.choice(6, p=pi));instant = 0.;samples = [(instant, state, False)]
        for j in range(100):
            delta = float(rng.choice([1., 3., 9., 27.]))
            if independent_labels:delta *= .01
            matrix = memory.kernel(pi.tolist(), math.log(2)/8., delta)
            state = int(rng.choice(6, p=pi if independent_labels else matrix[state]))
            instant += delta*scale;samples.append((instant, state, False))
        result.append(stream("kernel-software-"+str(i), samples))
    return result


def fit(values, **kwargs):
    return memory.fit_label_memory(values, classifier_sha256=MODEL,
        classifier_reference_prior=REFERENCE,
        label_target_contract_sha256=memory.label_target_contract_sha256(),
        software_fixture=True, **kwargs)


def encoded(value):return memory.canonical(value)


def load(value, **kwargs):
    raw = encoded(value)
    return memory.load_memory_artifact(raw, memory.sha256(raw), classifier_sha256=MODEL,
        classifier_reference_prior=REFERENCE,
        label_target_contract_sha256=memory.label_target_contract_sha256(), **kwargs)


class LabelMemoryR08aTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.streams = generated();cls.fitted = fit(cls.streams)
        if cls.fitted["status"] != "fitted_label_memory_candidate":raise AssertionError(cls.fitted)

    def filter(self, variant=memory.VARIANTS[2]):
        raw = encoded(self.fitted)
        return memory.LabelMemoryFilter.from_artifact(raw, memory.sha256(raw), variant=variant,
            classifier_sha256=MODEL, classifier_reference_prior=REFERENCE,
            label_target_contract_sha256=memory.label_target_contract_sha256(), allow_software_fixture=True)

    @staticmethod
    def update(model, scores, receipt, **kwargs):
        values = {"scope_id": "protected-service", "episode_id": "actual-episode", "clock_id": "original-clock",
                  "original_receipt_s": receipt, "classifier_sha256": MODEL}
        values.update(kwargs)
        return model.update("actual-entity", scores, **values)

    def test_frozen_amendment_pin_and_known_semigroup(self):
        self.assertEqual(memory.load_amendment()["protocol_id"], "lab02-enterprise-state-r08a-receipt-memory")
        pi = [.4, .2, .15, .1, .08, .07];rate = math.log(2)/8
        a, b = memory.kernel(pi, rate, 3), memory.kernel(pi, rate, 19)
        self.assertTrue(np.all(a >= 0));np.testing.assert_allclose(a.sum(axis=1), 1)
        np.testing.assert_allclose(a@b, memory.kernel(pi, rate, 22), atol=1e-14)
        np.testing.assert_allclose(np.asarray(pi)@a, pi, atol=1e-14)
        np.testing.assert_allclose(memory.kernel(pi, rate, 0), np.eye(6))
        self.assertAlmostEqual(memory.kernel(pi, rate, 8)[0, 0], .5+.5*pi[0])

    def test_synthetic_kernel_recovery_is_software_only_and_profiles_not_confidence_intervals(self):
        artifact = self.fitted
        self.assertLess(abs(math.log(artifact["half_life_s"]/8)), .25)
        self.assertEqual(artifact["software_fixture"], True)
        self.assertFalse(artifact["fit_diagnostics"]["relative_profile_is_confidence_interval"])
        self.assertEqual(len(artifact["fit_diagnostics"]["grid_log_half_life_s"]), 257)
        self.assertGreaterEqual(min(artifact["support"]["components_per_left_state"]), 10)
        expected_pi = (np.asarray(artifact["support"]["endpoint_counts"])+.5)/(artifact["support"]["known_endpoints"]+3)
        np.testing.assert_allclose(artifact["pi"], expected_pi)
        with self.assertRaisesRegex(ValueError, "software fixture"):
            load(artifact)

    def test_weighted_reference_is_actual_weighted_mass_not_unweighted_prevalence(self):
        counts = [100, 50, 20, 10, 4, 2]
        weights = [sum(counts)/(6*count) for count in counts]
        np.testing.assert_allclose(memory.reference_prior_from_weighted_masses(counts, weights), REFERENCE)
        with self.assertRaisesRegex(ValueError, "uniform weighted reference"):
            memory.fit_label_memory(self.streams, classifier_sha256=MODEL,
                classifier_reference_prior=(np.asarray(counts)/sum(counts)).tolist(),
                label_target_contract_sha256=memory.label_target_contract_sha256(), software_fixture=True)

    def test_neutral_scores_propagate_prior_and_long_gap_limit_is_static_control(self):
        pi = [.4, .2, .15, .1, .08, .07]
        prior = [.1, .1, .2, .2, .2, .2]
        np.testing.assert_allclose(memory.fuse_scores(REFERENCE, prior, REFERENCE), prior)
        raw = [.01, .01, .94, .01, .02, .01]
        long_prior = np.asarray(prior)@memory.kernel(pi, math.log(2)/8, 10000)
        np.testing.assert_allclose(memory.fuse_scores(raw, long_prior.tolist(), REFERENCE),
                                   memory.fuse_scores(raw, pi, REFERENCE), atol=1e-14)
        self.assertFalse(np.allclose(memory.fuse_scores(raw, pi, REFERENCE), raw))

    def test_unknown_discontinuity_and_large_gap_break_adjacent_pairs(self):
        values = [stream("breaks", [(0, 0, False), (1, None, False), (2, 1, False),
                                  (3, 2, False), (40, 3, False), (41, 4, True)])]
        artifact = fit(values);support = artifact["support"]
        self.assertEqual(artifact["status"], "refused_insufficient_train_support")
        self.assertEqual(support["pair_count"], 1)
        self.assertEqual(support["pairs_per_left_state"], [0, 1, 0, 0, 0, 0])
        self.assertEqual(support["skipped"], {"unknown_endpoint": 1, "explicit_discontinuity": 1, "gap_over_limit": 1})
        self.assertIsNone(artifact["lambda_per_s"])
        with self.assertRaisesRegex(ValueError, "unfitted/refused"):
            raw = encoded(artifact)
            memory.LabelMemoryFilter.from_artifact(raw, memory.sha256(raw), classifier_sha256=MODEL,
                classifier_reference_prior=REFERENCE, label_target_contract_sha256=memory.label_target_contract_sha256(), allow_software_fixture=True)

    def test_renaming_trajectories_cannot_create_independent_components(self):
        values = copy.deepcopy(self.streams)
        for i, item in enumerate(values):
            item["stream_id"] = "renamed-"+str(i)
            item["dependence_groups"]["identity"] = ["one-shared-service-principal"]
        artifact = fit(values)
        self.assertEqual(artifact["support"]["independent_components"], 1)
        self.assertEqual(artifact["support"]["components_per_left_state"], [1]*6)
        self.assertEqual(artifact["status"], "refused_insufficient_train_support")
        duplicate = copy.deepcopy(self.streams[0]);duplicate["stream_id"] = "renamed-original-endpoints"
        with self.assertRaisesRegex(ValueError, "duplicate original endpoint"):
            fit([self.streams[0], duplicate])

    def test_independent_labels_drive_real_boundary_refusal_instead_of_fictitious_fit(self):
        artifact = fit(generated(independent_labels=True))
        self.assertEqual(artifact["status"], "refused_boundary_optimum")
        self.assertIsNone(artifact["lambda_per_s"]);self.assertIsNone(artifact["half_life_s"])
        self.assertGreaterEqual(min(artifact["support"]["pairs_per_left_state"]), 20)

    def test_all_stay_and_all_changed_cannot_satisfy_mixed_support(self):
        for changed in (False, True):
            values = [stream("mixed-"+str(i), [(float(j%3+1+j*3), (i+j)%6 if changed else i%6, False)
                                                for j in range(31)]) for i in range(60)]
            artifact = fit(values)
            self.assertEqual(artifact["status"], "refused_insufficient_train_support")
            self.assertEqual(artifact["support"]["stay_pairs" if changed else "changed_pairs"], 0)

    def test_time_unit_rescaling_uses_actual_deltas(self):
        # Original deltas <=27 s remain within max_pair_gap after scaling .5.
        scaled = fit(generated(scale=.5))
        self.assertEqual(scaled["status"], "fitted_label_memory_candidate")
        self.assertAlmostEqual(scaled["half_life_s"]/self.fitted["half_life_s"], .5, places=5)
        self.assertAlmostEqual(scaled["lambda_per_s"]/self.fitted["lambda_per_s"], 2., places=5)

    def test_profile_optimizer_refines_multiple_modes_and_refuses_broad_profiles(self):
        policy = memory.load_amendment()["memory_policy"]
        args = (np.array([0]), np.array([0]), np.array([1.]), np.full(6, 1/6), policy)
        # These adversarial objective fixtures test only the generic 1D search,
        # not likelihood of real or kernel-generated endpoint observations.
        def bimodal(theta, *unused):return -min((theta-2.)**2, (theta-5.)**2)*100
        with patch.object(memory, "_likelihood", side_effect=bimodal):
            status, _, profile = memory._optimize(*args)
        self.assertEqual(status, "refused_nonunique_optimum")
        self.assertGreaterEqual(profile["near_optimum_count"], 2)
        def broad(theta, *unused):return -(theta-4.)**2*.01
        with patch.object(memory, "_likelihood", side_effect=broad):
            status, _, profile = memory._optimize(*args)
        self.assertEqual(status, "refused_weak_identifiability")
        self.assertGreater(profile["relative_profile_ratio"], 16)

    def test_actual_endpoint_likelihood_subgrid_valley_refuses_disconnected_profile(self):
        # Peer-reviewed numerical counterexample: the true 2-log-likelihood
        # level set has a narrow gap BETWEEN the 257 grid knots. All frozen
        # support checks pass. No likelihood/objective is mocked in this test.
        short = 6.312952741405191
        values = [];endpoint_counts = [0]*6
        def pair(left, right, delta):
            values.append(stream("subgrid-pair-"+str(len(values)), [(0., left, False), (delta, right, False)]))
            endpoint_counts[left] += 1;endpoint_counts[right] += 1
        for count, left, right, delta in ((115, 0, 0, 30.), (122, 0, 1, 30.),
                                          (55, 0, 0, short), (97, 0, 1, short)):
            for _ in range(count):pair(left, right, delta)
        for q in range(1, 6):
            for _ in range(20):pair(q, q, 1e-6)
        for q, count in enumerate(endpoint_counts):
            for _ in range(559-count):
                values.append(stream("subgrid-singleton-"+str(len(values)), [(0., q, False)]))
        artifact = fit(values)
        self.assertEqual(artifact["support"]["endpoint_counts"], [559]*6)
        self.assertEqual(artifact["support"]["components_per_left_state"], [389, 20, 20, 20, 20, 20])
        self.assertEqual(artifact["status"], "refused_weak_identifiability")
        self.assertIsNone(artifact["lambda_per_s"])
        intervals = artifact["fit_diagnostics"]["relative_profile_half_life_intervals_s"]
        self.assertEqual(len(intervals), 2)
        self.assertLess(intervals[0][1], intervals[1][0])
        # A correctly refused artifact also survives strict round-trip loading.
        self.assertEqual(load(artifact, allow_software_fixture=True)["status"], artifact["status"])

    def test_default_measured_fit_requires_independent_provenance_and_fixtures_cannot_borrow_it(self):
        kwargs = {"classifier_sha256": MODEL, "classifier_reference_prior": REFERENCE,
                  "label_target_contract_sha256": memory.label_target_contract_sha256()}
        with self.assertRaisesRegex(ValueError, "pinned numerical TRAIN provenance"):
            memory.fit_label_memory(self.streams, **kwargs)
        with self.assertRaisesRegex(ValueError, "cannot borrow measured provenance"):
            memory.fit_label_memory(self.streams, **kwargs, software_fixture=True, provenance_raw=b"{}", provenance_sha256="a"*64)
        promoted = copy.deepcopy(self.fitted);promoted["software_fixture"] = False
        with self.assertRaisesRegex(ValueError, "promotion"):
            load(promoted, allow_software_fixture=True)

    def test_source_change_during_fit_cannot_seal_a_different_implementation_pin(self):
        values = [stream("source-change", [(0., 0, False), (1., None, False)])]
        with patch.object(memory, "_implementation_pin", side_effect=["a"*64, "b"*64]):
            with self.assertRaisesRegex(ValueError, "implementation changed during numerical fitting"):
                fit(values)

    def test_conditional_provenance_pin_binds_target_model_and_exact_original_inventory(self):
        values = [stream("provenance-software-example", [(0, 0, False), (1, None, False)])]
        binding = {"schema_version": 1, "kind": memory.PROVENANCE_KIND, "partition": "train",
            "parent_protocol_sha256": memory.PARENT_SHA256, "amendment_sha256": memory.AMENDMENT_SHA256,
            "label_target_contract_sha256": memory.label_target_contract_sha256(),
            "training_inventory_sha256": memory.training_inventory_sha256(values),
            "dependence_inventory_sha256": memory.dependence_inventory_sha256(values),
            "classifier_sha256": MODEL, "classifier_reference_prior": REFERENCE,
            "cohort_index_sha256": "1"*64, "source_inventory_sha256": "2"*64,
            "oracle_inventory_sha256": "3"*64, "original_clock_contract": memory.CLOCK_CONTRACT}
        raw = encoded(binding);pin = memory.sha256(raw)
        kwargs = {"classifier_sha256": MODEL, "classifier_reference_prior": REFERENCE,
                  "label_target_contract_sha256": memory.label_target_contract_sha256(),
                  "provenance_raw": raw, "provenance_sha256": pin}
        artifact = memory.fit_label_memory(values, **kwargs)
        self.assertEqual(artifact["status"], "refused_insufficient_train_support")
        self.assertIn("conditional_on_external_oracle_admission", artifact["input_assurance"])
        restored = load(artifact, expected_training_provenance_sha256=pin)
        self.assertEqual(restored["training_inventory_sha256"], binding["training_inventory_sha256"])
        with self.assertRaisesRegex(ValueError, "provenance pin"):
            load(artifact)
        changed = copy.deepcopy(values);changed[0]["samples"][0]["state_label"] = 1
        with self.assertRaisesRegex(ValueError, "TRAIN/dependence inventory mismatch"):
            memory.fit_label_memory(changed, **kwargs)
        with self.assertRaisesRegex(ValueError, "pinned numerical TRAIN provenance"):
            memory.fit_label_memory(values, **{**kwargs, "provenance_sha256": "0"*64})

    def test_artifact_policy_source_target_reference_and_status_are_bound(self):
        for field, replacement in (("amendment_sha256", "a"*64), ("classifier_sha256", "b"*64),
                                   ("label_target_contract_sha256", "d"*64), ("implementation_sha256_utf8_lf", "e"*64),
                                   ("status", "deployed"), ("lambda_per_s", None)):
            artifact = copy.deepcopy(self.fitted);artifact[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                load(artifact, allow_software_fixture=True)
        artifact = copy.deepcopy(self.fitted);artifact["memory_policy"]["max_pair_gap_s"] = 3600
        with self.assertRaisesRegex(ValueError, "binding mismatch"):
            load(artifact, allow_software_fixture=True)
        raw = encoded(self.fitted)
        with self.assertRaisesRegex(ValueError, "pinned memory artifact"):
            memory.load_memory_artifact(raw+b" ", memory.sha256(raw), classifier_sha256=MODEL,
                classifier_reference_prior=REFERENCE, label_target_contract_sha256=memory.label_target_contract_sha256(), allow_software_fixture=True)

    def test_loader_refuses_nested_profile_or_support_tampering_even_with_a_new_self_hash(self):
        for mutation in ("profile_grid", "profile_ties", "profile_width", "support_boolean", "rate_status", "unknown_field"):
            artifact = copy.deepcopy(self.fitted)
            if mutation == "profile_grid":artifact["fit_diagnostics"]["grid_log_half_life_s"][1] = 100.
            elif mutation == "profile_ties":artifact["fit_diagnostics"]["near_optimum_count"] = 2
            elif mutation == "profile_width":artifact["fit_diagnostics"]["relative_profile_ratio"] = 1.
            elif mutation == "support_boolean":artifact["support"]["pair_count"] = True
            elif mutation == "rate_status":
                artifact["status"] = "refused_boundary_optimum"
                artifact["reason"] = "optimum_reaches_preregistered_half_life_boundary"
                artifact["lambda_per_s"] = artifact["half_life_s"] = None
            else:artifact["fit_diagnostics"]["trusted"] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                load(artifact, allow_software_fixture=True)

    def test_slow_decision_preserves_original_receipts_memory_and_previous_output(self):
        immediate, delayed = self.filter(), self.filter()
        scores = [.01, .01, .94, .01, .02, .01]
        a = self.update(immediate, scores, 1.)
        b = self.update(delayed, scores, 1., decision_time_s=1000.)
        self.assertEqual(a["final_uncalibrated_distribution"], b["final_uncalibrated_distribution"])
        a["final_uncalibrated_distribution"][0] = 1.;a["predicted_prior"][0] = 1.
        next_a = self.update(immediate, REFERENCE, 5.)
        next_b = self.update(delayed, REFERENCE, 5., decision_time_s=2000.)
        self.assertEqual(next_a["elapsed_s"], 4.)
        self.assertEqual(next_a["final_uncalibrated_distribution"], next_b["final_uncalibrated_distribution"])
        with self.assertRaisesRegex(ValueError, "cannot precede"):
            self.update(self.filter(), scores, 5., decision_time_s=4.)

    def test_scope_episode_clock_discontinuity_and_gap_reset_without_entity_bridging(self):
        scores = [.01, .01, .94, .01, .02, .01]
        pi = self.fitted["pi"]
        for change in ({"scope_id": "another-target"}, {"episode_id": "another-episode"},
                       {"clock_id": "new-clock"}, {"discontinuity": True}):
            model = self.filter();self.update(model, scores, 1.)
            result = self.update(model, REFERENCE, 2., **change)
            np.testing.assert_allclose(result["predicted_prior"], pi)
        model = self.filter();self.update(model, scores, 1.)
        result = self.update(model, REFERENCE, 32.)
        self.assertEqual(result["reset_reason"], "gap_over_limit")
        np.testing.assert_allclose(result["predicted_prior"], pi)
        with self.assertRaisesRegex(ValueError, "must advance"):
            self.update(model, scores, 31., scope_id="another-target")
        result = model.update("another-entity", REFERENCE, scope_id="protected-service", episode_id="actual-episode",
                              clock_id="original-clock", original_receipt_s=1., classifier_sha256=MODEL)
        np.testing.assert_allclose(result["predicted_prior"], pi)

    def test_missing_score_has_diagnostic_prior_but_no_distribution_or_accepted_state(self):
        model = self.filter();self.update(model, [.01, .01, .94, .01, .02, .01], 1.)
        missing = self.update(model, None, 2.)
        self.assertIsNone(missing["final_uncalibrated_distribution"])
        self.assertFalse(missing["state_accepted"])
        self.assertFalse(missing["physical_transition_claimed"])
        self.assertIsNotNone(missing["predicted_prior"])
        result = self.update(model, REFERENCE, 3.)
        np.testing.assert_allclose(result["predicted_prior"], self.fitted["pi"])

    def test_controls_share_exact_raw_scores_and_calibrated_feedback_is_rejected(self):
        raw = [.01, .01, .94, .01, .02, .01]
        a = self.update(self.filter(memory.VARIANTS[0]), raw, 1.)
        b = self.update(self.filter(memory.VARIANTS[1]), raw, 1.)
        c = self.update(self.filter(memory.VARIANTS[2]), raw, 1.)
        self.assertEqual(a["raw_distribution"], b["raw_distribution"])
        self.assertEqual(a["final_uncalibrated_distribution"], raw)
        self.assertEqual(b["final_uncalibrated_distribution"], c["final_uncalibrated_distribution"])
        for stage in ("temperature_calibrated", "fused_memory"):
            with self.assertRaisesRegex(ValueError, "feedback"):
                self.update(self.filter(), raw, 1., score_stage=stage)
        with self.assertRaisesRegex(ValueError, "another classifier"):
            self.update(self.filter(), raw, 1., classifier_sha256="a"*64)
        model = self.filter()
        with self.assertRaises(AttributeError):model.variant = "silently-replaced-control"

    def test_numerical_inputs_cannot_alias_boolean_strings_unknown_or_clock_resets(self):
        original = [stream("invalid", [(0, 0, False), (1, 1, False)])]
        for field, replacement in (("state_label", True), ("state_label", "1"),
                                   ("original_receipt_s", float("nan")), ("discontinuity", 1)):
            values = copy.deepcopy(original);values[0]["samples"][1][field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):fit(values)
        values = copy.deepcopy(original);values[0]["samples"][1]["original_receipt_s"] = 0.
        with self.assertRaisesRegex(ValueError, "strictly advance"):fit(values)
        values = copy.deepcopy(original);values[0]["samples"][1]["decision_time_s"] = 100.
        with self.assertRaisesRegex(ValueError, "closed numerical schema"):fit(values)
        for scores in ([True]*6, [".16666666666666666"]*6, [float("nan")]*6):
            with self.assertRaises(ValueError):memory.fuse_scores(scores, REFERENCE, REFERENCE)

    def test_lawful_simultaneous_frames_require_upstream_coalescence_without_microdeltas(self):
        values = [stream("same-readchunk", [(1., 3, False), (1., 4, False)])]
        with self.assertRaisesRegex(ValueError, "strictly advance"):
            fit(values)
        model = self.filter()
        original = self.update(model, REFERENCE, 1.)
        with self.assertRaisesRegex(ValueError, "receipt must advance"):
            self.update(model, REFERENCE, 1.)
        # Refusal does not retime the first output or insert a zero-time step.
        self.assertEqual(original["original_receipt_s"], 1.)
        self.assertIsNone(original["elapsed_s"])


if __name__ == "__main__":unittest.main()
