"""Split and feature invariants of train-only source-context augmentation."""
from copy import deepcopy
import unittest
from context_augmentation import augment_training_context,CONTEXT_VARIANTS
from r07_features import SOURCE_TRUST_FEATURES
from source_trust import aggregate_source_context


class ContextAugmentationTests(unittest.TestCase):
    def rows(self):
        rows=[]
        for family in ("train-a","train-b"):
            for index in range(3):
                event={"source":"flow","occurred_s":index,"received_s":index,
                       "target":"server","subject_id":"identity-never-a-feature"}
                record={"family_id":family,"window_index":index,"state_label":int(family=="train-b"),
                        "attack_binary":int(family=="train-b"),"events":[event]}
                features={"flow_event_count":1.,"anomaly_score":2.,**aggregate_source_context([event])}
                rows.append((record,features))
        return rows

    def augment(self,rows):
        return augment_training_context(rows,training_family_ids={"train-a","train-b"},
                validation_family_ids={"validation"},test_family_ids={"test"})

    def test_only_training_families_are_copied_and_inputs_immutable(self):
        rows=self.rows();original=deepcopy(rows)
        result,meta=self.augment(rows)
        self.assertEqual(rows,original)
        self.assertEqual(len(result),len(rows)*4)
        self.assertEqual({r["family_id"] for r,f in result},{"train-a","train-b"})
        self.assertEqual(meta["validation_rows_augmented"],0)
        self.assertEqual(meta["test_rows_augmented"],0)
        result[-1][0]["events"][0]["target"]="changed-copy"
        self.assertEqual(rows,original)

    def test_every_variant_is_constant_across_family_windows_and_retains_behavior(self):
        rows=self.rows();result,meta=self.augment(rows)
        for variant in CONTEXT_VARIANTS:
            for family in ("train-a","train-b"):
                copied=[(r,f) for r,f in result if r.get("context_augmentation_variant")==variant and r["family_id"]==family]
                self.assertEqual(len(copied),3)
                signatures={tuple(f[k] for k in SOURCE_TRUST_FEATURES) for r,f in copied}
                self.assertEqual(len(signatures),1)
                for r,f in copied:
                    self.assertEqual(r["state_label"],int(family=="train-b"))
                    self.assertEqual(f["flow_event_count"],1.)
                    self.assertNotIn("anomaly_score",f)
                    self.assertNotIn("state_label",f)
                    self.assertNotIn("subject_id",f)

    def test_identity_and_authorization_features_vary_without_label_changes(self):
        result,meta=self.augment(self.rows())
        features={r["context_augmentation_variant"]:f for r,f in result if r.get("context_augmentation_variant")}
        missing=features["missing_context"]
        approved=features["trusted_approved_in_scope"]
        no_ticket=features["trusted_in_scope_without_ticket"]
        self.assertEqual(missing["source_context_missing_fraction"],1.)
        self.assertEqual(missing["source_identity_verified_fraction"],0.)
        self.assertEqual(approved["source_identity_verified_fraction"],1.)
        self.assertEqual(approved["source_authorized_test_fraction"],1.)
        self.assertEqual(no_ticket["source_authorized_test_fraction"],0.)
        self.assertEqual(no_ticket["source_known_principal_fraction"],1.)

    def test_rejects_nontrain_inputs_overlap_and_feature_labels(self):
        rows=self.rows()
        for invalid in ("validation","test"):
            bad=deepcopy(rows);bad[0][0]["family_id"]=invalid
            with self.assertRaises(ValueError):self.augment(bad)
        with self.assertRaises(ValueError):
            augment_training_context(rows,training_family_ids={"train-a","train-b"},test_family_ids={"train-a"})
        rows[0][1]["state_label"]=0
        with self.assertRaises(ValueError):self.augment(rows)

    def test_training_wires_only_augmented_train_into_p2_p3_and_benign_profile(self):
        import json,tempfile,joblib
        from pathlib import Path
        from unittest.mock import patch
        from r07_scenarios import generate
        from r07_train import run,fit_state
        from r07_features import P1,P2,P3
        calls=[]
        def record_fit(rows,features):
            calls.append((features,len(rows),{r["family_id"] for r,f in rows}))
            return fit_state(rows,features)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);generate(root/"data.jsonl",seed=41,families=5)
            with patch("r07_train.fit_state",side_effect=record_fit):
                report=run(root/"data.jsonl",root/"out",41,augment_source_context=True)
            manifest=json.loads((root/"out/manifest.json").read_text())
            train=set(manifest["split_family_ids"]["train"])
            original_rows=report["counts"]["split_records"]["train"]
            self.assertEqual([(f,n) for f,n,ids in calls],[(P1,original_rows),(P2,4*original_rows),(P3,4*original_rows)])
            self.assertTrue(all(ids==train for f,n,ids in calls))
            raw=[json.loads(line) for line in (root/"data.jsonl").read_text().splitlines()]
            benign_train=sum(r["family_id"] in train and not r["attack_binary"] for r in raw)
            bundle=joblib.load(root/"out/models.joblib")
            self.assertEqual(bundle["anomaly_model"].n_fit_,4*benign_train)
            self.assertEqual(report["experiment_variant"],"source-context-augmented-v1")
            self.assertEqual(manifest["source_context_augmentation"]["test_rows_augmented"],0)


if __name__=="__main__":
    unittest.main()
