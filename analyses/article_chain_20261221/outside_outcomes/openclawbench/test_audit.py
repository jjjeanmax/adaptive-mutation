import json
import unittest

import audit as a


class TestArchive(unittest.TestCase):
    def test_key_includes_model_and_no_overwrite(self):
        row = dict(source_model='a', trajectory_id='t')
        self.assertEqual(len(a.indexed([row, dict(row, source_model='b')])), 2)
        with self.assertRaises(ValueError):
            a.indexed([row, row])

    def test_arguments_and_batch(self):
        # Plain words mentioning a tool are not treated as calls.
        step = dict(action_text='text [toolCall x] {}\n[toolCall x] {"b":2,"a":1}\n[toolCall y] {}')
        self.assertEqual(a.parse_step(step), [('x', '{"a":1,"b":2}'), ('y', '{}')])

    def test_broken_argument_stops_argument_prefix_only(self):
        marks = '[toolCall x] {}\n[toolCall y] {"a":\n[toolCall z] {}'
        step = dict(action_text=marks, event_type='tool_call')
        names, args = a.observe([step], a.Counter())
        self.assertEqual(names, ('x','y','z'))
        self.assertEqual(args, (('x','{}'),))

    def test_missing_action_not_skipped(self):
        row = dict(action_text='{}', event_type='read')
        nxt = dict(action_text='[toolCall a] {}', event_type='read')
        self.assertEqual(a.observe([row, nxt], a.Counter()), ((), ()))

    def test_end_not_mistaken_for_observation(self):
        rows = a.prefixes([('ab','a'), ('ab','ac'), ('ab','ba'), ('a','')])
        self.assertEqual(rows[0], dict(k=1, eligible=3, equal=2, first_difference=1))
        self.assertEqual(rows[1], dict(k=2, eligible=2, equal=0, first_difference=1))

    def test_aggregate_conservation(self):
        r = json.loads((a.HERE / 'result.json').read_bytes())
        self.assertEqual(sum(r['gold_by_model'].values()), 300)
        self.assertEqual(r['human_then_v2_binary'], {'00':255, '01':20, '11':25})
        self.assertEqual(sum(map(sum, (v.values() for v in r['first_name_by_label'].values()))), 300)
        self.assertEqual(sum(r['human_by_subset']['gold300_test'].values()), 300)
        self.assertEqual(r['contrasts']['same_task']['pairs'], 2)
        self.assertEqual(r['contrasts']['all']['pairs'], 25*275)
        for group in r['contrasts'].values():
            for kind in ('names','names_and_args'):
                rows = group[kind]
                self.assertEqual(rows[0]['eligible'] + group[kind+'_no_paired_first'], group['pairs'])
                prev = group['pairs']
                for i, row in enumerate(rows, 1):
                    self.assertEqual(row['k'], i)
                    self.assertLessEqual(row['equal'] + row['first_difference'], min(prev, row['eligible']))
                    prev = row['equal']


if __name__ == '__main__':
    unittest.main()
