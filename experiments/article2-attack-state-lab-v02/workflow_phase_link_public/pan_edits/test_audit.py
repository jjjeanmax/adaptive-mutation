from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from .audit import analyze
from .blind import build_tables, export


def example():
    edits, gold, ballots = [], [], []
    for idx, (page, category) in enumerate([(7, 'regular'), (7, 'vandalism'), (9, 'regular')], 1):
        key = str(idx)
        edits.append(dict(editid=key, oldrevisionid=str(idx+5), newrevisionid=str(idx+9),
                          articleid=str(page), edittime='2009-11-28T15:00:00Z'))
        gold.append(dict(editid=key, **{'class': category}, annotators='3', totalannotators='3'))
        answer = 'no' if category == 'regular' else 'yes'
        ballots.extend({'editid': key, 'annotatorid': str(v), 'class': answer} for v in range(3))
    return edits, gold, ballots


class PairChecks(TestCase):
    def test_pairs_within_exact_resource_only(self):
        report, pairs = analyze(*example())
        self.assertEqual(len(pairs), 1)
        self.assertEqual(report['eligible_resources'], 2)
        self.assertEqual(report['max_correct_operation_and_page_on_paired_edits'], 1)
        self.assertEqual(set(pairs[0]), {'pair', 'resource', 'regular_votes', 'vandalism_votes',
                                         'regular_revision_sha256', 'vandalism_revision_sha256'})
        self.assertEqual(pairs[0]['regular_revision_sha256'],
                         sha256(b'PAN-WVC-10/3341488/newrevisionid/v1:10').hexdigest())
        self.assertEqual(pairs[0]['vandalism_revision_sha256'],
                         sha256(b'PAN-WVC-10/3341488/newrevisionid/v1:11').hexdigest())

    def test_repeated_worker_and_uncertainty_are_excluded(self):
        edits, gold, ballots = example()
        ballots[0]['annotatorid'] = ballots[1]['annotatorid']
        ballots[3]['class'] = 'dunno'
        gold[1]['annotators'] = '2'
        summary, pairs = analyze(edits, gold, ballots)
        self.assertEqual(pairs, [])
        self.assertEqual(summary['excluded_in_priority_order'], {'repeat_voter': 1, 'not_unanimous': 1})

    def test_join_and_published_tally_are_verified(self):
        edits, gold, ballots = example()
        with self.assertRaisesRegex(ValueError, 'join'):
            analyze(edits, gold[1:], ballots)
        gold[0]['annotators'] = '2'
        with self.assertRaisesRegex(ValueError, 'tally'):
            analyze(edits, gold, ballots)

    def test_fewer_than_three_and_new_revision_reuse(self):
        edits, gold, ballots = example()
        gold[0].update(annotators='2', totalannotators='2')
        summary, pairs = analyze(edits, gold, ballots[1:])
        self.assertEqual(summary['excluded_in_priority_order'], {'fewer_than_three_distinct': 1})
        self.assertFalse(pairs)
        edits[0]['newrevisionid'] = edits[1]['newrevisionid']
        with self.assertRaisesRegex(ValueError, 'revision reused'):
            analyze(edits, gold, ballots)

    def test_blind_export_join_and_observations(self):
        pairs = json.loads(Path(__file__).with_name('result.json').read_bytes())['pairs']
        with TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'export'
            self.assertEqual(export(pairs, dest), 150)
            observations = [json.loads(row) for row in (dest / 'observations.jsonl').read_bytes().splitlines()]
            reference = [json.loads(row) for row in (dest / 'reference.jsonl').read_bytes().splitlines()]
            with self.assertRaises(FileExistsError):
                export(pairs, dest)
        self.assertEqual(build_tables(list(reversed(pairs))), (observations, reference))
        obs_keys = [row['join_key'] for row in observations]
        ref_keys = [row['join_key'] for row in reference]
        self.assertEqual(obs_keys, sorted(obs_keys))
        self.assertNotEqual(obs_keys, ref_keys)
        self.assertEqual(len(set(obs_keys)), 150)
        self.assertCountEqual(obs_keys, ref_keys)
        target = {row['join_key']: row['label'] for row in reference}
        groups = defaultdict(Counter)
        for row in observations:
            self.assertEqual(set(row), {'join_key', 'features'})
            self.assertEqual(set(row['features']), {'operation', 'page'})
            self.assertEqual(row['features']['operation'], 'save_edit')
            groups[row['features']['page']][target[row['join_key']]] += 1
        self.assertEqual(len(groups), 75)
        for counts in groups.values():
            self.assertEqual(counts, {'regular': 1, 'vandalism': 1})
        for row in reference:
            self.assertEqual(set(row), {'join_key', 'label', 'votes'})
            self.assertGreaterEqual(row['votes'], 3)

    def test_same_revision_cannot_be_exported_twice(self):
        _, pairs = analyze(*example())
        with self.assertRaisesRegex(ValueError, 'repeated revision'):
            build_tables(pairs + pairs)
