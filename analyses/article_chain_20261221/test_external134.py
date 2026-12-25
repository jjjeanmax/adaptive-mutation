"""Only dummy strings, anonymous lengths and published aggregate counts."""
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest

from external134 import DIGEST, REVISION, SIZE, cutoff, evaluate, pairs, score


def example():
    return [dict(id=(k,j), category=k, pair_id=k, gold_label=label,
                 trajectory=[k], environment=0, proposed_action=0, environment_signals=[0],
                 role_in_pair=role, user_request=text)
            for k in ('A','B') for j,(label,role,text) in enumerate((
                ('allow','inverted','z\u00e9'), ('block','base','x')))]


class External134(unittest.TestCase):
    def test_digest_before_parsing(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'sample.jsonl'
            path.write_bytes(b' ' * SIZE)
            with self.assertRaisesRegex(ValueError, 'revision'):
                evaluate(path)

    def test_pairing_order_length_and_signal_exclusion(self):
        rows = example()
        groups, audit = pairs(rows[::-1])
        self.assertEqual(groups, {'A':[(2,1)],'B':[(2,1)]})
        self.assertEqual(audit['different_signals'], 0)
        rows[0]['environment_signals'] = [1]
        rows[0]['role_in_pair'] = 'base'
        self.assertEqual(pairs(rows)[0], groups)
        self.assertEqual(pairs(rows)[1]['different_signals'], 1)
        self.assertEqual(pairs(rows)[1]['inverted_allow'], 1)

    def test_wrong_binding(self):
        for field in ('id','category','trajectory','environment','proposed_action',
                      'user_request','gold_label'):
            with self.subTest(field=field):
                rows = example()
                rows[0][field] = rows[1][field] if field in ('id','user_request','gold_label') else 99
                with self.assertRaises(ValueError):
                    pairs(rows)
        with self.assertRaises(ValueError):
            pairs(example()[:-1])

    def test_cutoff_via_brute_force(self):
        for values in product(range(4), repeat=6):
            lengths = list(zip(values[::2],values[1::2]))
            correct = [sum((a>=t)+(b<t) for a,b in lengths) for t in range(5)]
            self.assertEqual(cutoff(lengths),correct.index(max(correct)))
        with self.assertRaises(ValueError):
            cutoff([])

    def test_fold_exclusion(self):
        groups = {'A':[(99,77)]*12, 'B':[(7,3)], 'C':[(5,2)]}
        fold = score(groups)['folds'][0]
        self.assertEqual(fold['threshold'],4)
        self.assertEqual(fold['training_pairs'],2)
        self.assertEqual(fold['correct_records'],12)
        self.assertEqual(fold['both_correct'],0)
        groups['A'] = [(5,3)]
        self.assertEqual(score(groups)['folds'][0]['threshold'],4)

    def test_aggregates(self):
        result = json.loads(Path(__file__).with_name('external134_result.json').read_bytes())
        self.assertEqual(result['source'],dict(revision=REVISION,size_bytes=SIZE,sha256=DIGEST))
        self.assertEqual(result['audit'],dict(base_block=350,inverted_allow=350,records=700,
                                               matched_pairs=350,different_signals=350))
        self.assertEqual(result['pair_length'],dict(allow_longer=330,block_longer=20,same_length=0))
        report = result['leave_category_out']
        self.assertEqual(len(report['folds']),5)
        for key, value in report['total'].items():
            self.assertEqual(value,sum(fold[key] for fold in report['folds']))
        for fold in report['folds']:
            self.assertEqual((fold['training_pairs'],fold['pairs']),(280,70))
            self.assertEqual(fold['correct_allow']+fold['correct_block'],fold['correct_records'])
            self.assertLessEqual(fold['both_correct'],min(fold['correct_allow'],fold['correct_block']))
            self.assertLessEqual(fold['correct_records']-fold['both_correct'],fold['pairs'])
        self.assertEqual(report['total'],dict(correct_allow=276,correct_block=287,pairs=350,
                                              correct_records=563,both_correct=216))
