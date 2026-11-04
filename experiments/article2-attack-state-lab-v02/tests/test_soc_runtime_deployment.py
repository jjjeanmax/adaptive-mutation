"""The deployment payload must exclude datasets/GT and retain frozen-model pinning."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


LAB = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("soc_stage", LAB / "deployment/soc-runtime/stage_runtime.py")
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)


class SocRuntimeDeploymentBoundaryTests(unittest.TestCase):
    def test_explicit_payload_excludes_raw_data_and_ground_truth_provenance(self):
        release, files, record = stage.payload()
        self.assertRegex(release, r"^r07-[a-f0-9]{16}$")
        expected = {*stage.MODULES, *stage.CONFIGS, *stage.Q2_HELPERS, "requirements-lock.txt",
                    "install-runtime.sh", "verify_runtime.py", "models/models.joblib",
                    "models/provenance.json", "runtime-manifest.json"}
        self.assertEqual(set(files), expected)
        self.assertIn("eve_telemetry_ingest.py", files)
        self.assertNotIn("run_r07.py", files)
        self.assertNotIn("generate_r07.py", files)
        self.assertFalse(any(name.endswith((".csv", ".jsonl")) for name in files))
        self.assertNotIn("manifest.json", files)
        provenance = json.loads(files["models/provenance.json"])
        for field in ("split_family_ids", "training_family_ids", "source_context_augmentation"):
            self.assertNotIn(field, provenance)
        self.assertFalse(record["dataset_copied"])
        self.assertFalse(record["ground_truth_copied"])
        self.assertEqual(files["models/models.joblib"],
                         (LAB / stage.FROZEN / "models.joblib").read_bytes())

    def frozen_fixture(self, directory):
        frozen = Path(directory) / stage.FROZEN
        frozen.mkdir(parents=True)
        for name in ("manifest.json", "models.joblib"):
            (frozen / name).write_bytes((LAB / stage.FROZEN / name).read_bytes())
        return frozen

    def test_corrupted_model_is_refused_before_any_source_or_ssh_work(self):
        with tempfile.TemporaryDirectory() as directory:
            frozen = self.frozen_fixture(directory)
            model = bytearray((frozen / "models.joblib").read_bytes())
            model[0] ^= 1
            (frozen / "models.joblib").write_bytes(model)
            with self.assertRaisesRegex(ValueError, "Frozen selected model checksum mismatch"):
                stage.payload(Path(directory))

    def test_changed_manifest_pin_is_refused_even_when_model_bytes_are_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            frozen = self.frozen_fixture(directory)
            manifest = json.loads((frozen / "manifest.json").read_text())
            manifest["models_sha256"] = "0" * 64
            (frozen / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "Frozen selected model checksum mismatch"):
                stage.payload(Path(directory))


if __name__ == "__main__":
    unittest.main()
