import copy
import tempfile
import unittest
from pathlib import Path
from dataset_audit import audit_records
from r07_scenarios import generate
from r07_train import read_jsonl


class DatasetAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'dataset.jsonl'
            generate(path, seed=101, families=5)
            cls.records = read_jsonl(path)

    def test_complete_fixture_covers_all_fifteen_behavior_labels(self):
        report = audit_records(self.records)
        self.assertEqual(report['unrepresented_behaviors'], [])
        self.assertEqual(len(report['scenarios']), 26)
        self.assertIn('T1046', report['attack_id_support'])
        self.assertIn('T1018', report['attack_id_support'])

    def test_wrong_attack_id_is_rejected(self):
        rows = copy.deepcopy(self.records)
        row = next(r for r in rows if r['scenario'] == 'api_enumeration' and r['attack_binary'])
        row['attack_ids'] = ['T1046']
        with self.assertRaisesRegex(ValueError, 'ATT&CK IDs'):
            audit_records(rows)

    def test_duplicate_family_window_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            audit_records(self.records + [self.records[0]])

    def test_binary_and_state_labels_must_agree(self):
        rows = copy.deepcopy(self.records)
        rows[0]['attack_binary'] = 1
        with self.assertRaisesRegex(ValueError, 'contradicts'):
            audit_records(rows)

    def test_family_cannot_cross_scenario_strata(self):
        rows = copy.deepcopy(self.records)
        rows[1]['scenario'] = 'another_scenario'
        with self.assertRaisesRegex(ValueError, 'crosses scenario'):
            audit_records(rows)


if __name__ == '__main__':
    unittest.main()
