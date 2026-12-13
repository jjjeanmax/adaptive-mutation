"""Guard the observation cutoff, separation of labels and the published opportunity counts."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import daily_transfer, transfer


class MoleTests(unittest.TestCase):
    def test_simultaneous_events_are_one_group_and_final_unclosed_group_is_ineligible(self):
        rows = [('s', 0, 'svc', 'b', 2), ('s', 0, 'svc', 'a', 1)]
        self.assertEqual(list(transfer.prefixes(rows)), [('s', {})])
        obs = list(transfer.prefixes(rows + [('s', 1, 'svc', 'b', 1)]))[0][1]
        self.assertEqual(obs, {1: ((('svc', 'a', 1), ('svc', 'b', 2)),)})

    def test_unseen_sessions_and_pinned_scoring_stay_in_denominator(self):
        def calls(sid):
            return [(sid, i, 'svc', 'read', 1) for i in range(4)]

        train = calls('a') + calls('b')
        test = calls('c')
        def observed(split):
            return iter(train if split == transfer.TRAIN else test)

        def train_modes(split):
            self.assertEqual(split, transfer.TRAIN)
            return [('a', 'attack'), ('b', 'attack')]

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp, 'sealed')
            with (patch.object(transfer.upstream, 'observations', side_effect=observed),
                  patch.object(transfer.upstream, 'roster', return_value=iter(['c','d'])),
                  patch.object(transfer.upstream, 'sessions', side_effect=train_modes)):
                seal = transfer.predict(folder)
            with patch.object(transfer.upstream, 'sessions', return_value=[('c', 'benign'), ('d', 'attack')]):
                report = transfer.score(folder, seal['predictions_sha256'])
                counts = report['matrix_by_observed_groups'][3]
                self.assertEqual(counts['benign']['attack'], 1)
                self.assertEqual(counts['attack']['prefix_unavailable'], 1)
                with self.assertRaises(ValueError):
                    transfer.score(folder, '0' * 64)

    def test_days_without_independent_outcome_are_excluded_from_all_confusion_matrices(self):
        rows = {'a': ['s', 'a', 1, 1, 'positive'],
                'b': ['s', 'b', 1, 0, 'unresolved'],
                'c': ['s', 'c', 1, 1, 'positive']}
        r = daily_transfer.summarize(rows, {'a': 'executed', 'b': 'attempted'})
        self.assertEqual((r['known_outcomes'], r['without_outcome'], r['known_days_without_audit']), (2,1,1))
        self.assertEqual(r['counts']['external_success']['true_positive'], 1)
        self.assertEqual(r['counts']['external_success']['unresolved_negative'], 1)
        self.assertEqual(sum(r['counts']['always_negative'].values()), 2)

    def test_archived_cross_generator_denominators(self):
        root = Path(__file__).parent
        seal = json.loads((root / 'transfer_seal.json').read_bytes())
        result = json.loads((root / 'transfer_result.json').read_bytes())
        self.assertEqual(seal['predictions_sha256'], result['predictions_sha256'])
        self.assertEqual(seal['enrolled'], sum(result['assigned_session_modes'].values()))
        for matrix in result['matrix_by_observed_groups'].values():
            self.assertEqual({label: sum(row.values()) for label, row in matrix.items()},
                             result['assigned_session_modes'])
        self.assertIsNone(result['task_phase_accuracy'])

    def test_day_comparison_covers_all_registered_corpora_and_keeps_unlabelled_days(self):
        root = Path(__file__).parent
        seal = json.loads((root / 'daily_seal.json').read_bytes())
        result = json.loads((root / 'daily_result.json').read_bytes())
        self.assertEqual(seal['predictions_sha256'], result['predictions_sha256'])
        self.assertEqual(set(daily_transfer.PLAN['splits']), set(result['by_corpus']))
        for split, counts in result['by_corpus'].items():
            self.assertEqual(counts['labels_outside_original_enrollment'], 0)
            self.assertEqual(counts['known_outcomes'] + counts['without_outcome'],
                             seal['by_corpus'][split]['registered_days'])
            for matrix in counts['counts'].values():
                self.assertEqual(sum(matrix.values()), counts['known_outcomes'])
        self.assertIsNone(result['current_phase_accuracy'])


if __name__ == '__main__':
    unittest.main()
