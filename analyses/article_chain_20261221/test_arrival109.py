"""Read-only, offline checks against committed synthetic telemetry."""
import json
from pathlib import Path
import unittest

import arrival109 as a


class ArrivalTests(unittest.TestCase):
    def test_exact_published_counts(self):
        expected = json.loads(Path(__file__).with_name('arrival109_result.json').read_bytes())
        got = a.audit()
        self.assertEqual(got, expected)
        self.assertEqual(got['follow']['both_keys_before_either_read'],512)
        self.assertEqual(got['follow']['first_estimate_to_first_read']['before'],0)
        self.assertEqual(got['follow']['sql_pages'],3072)
        groups = [got[k] for k in ('purpose','neighbor','prefix','crossed')]
        self.assertEqual([x['decision_to_first_read']['before'] for x in groups],[96,194,0,0])
        self.assertEqual(sum(x['before_first_attested_read']['before'] for x in groups),1826)
        self.assertEqual(sum(x['registered'] for x in groups),2112)
        self.assertEqual(sum(x['source_reply_to_forward_check']['n'] for x in groups),3726)

    def test_equal_times_do_not_count_as_early(self):
        s = a.timing([-5,0,5])
        self.assertEqual([s[k] for k in ('before','equal','after')],[1,1,1])

    def test_wrong_neighbor_or_missing_call_rejected(self):
        for fault in ('task','operation','nonce'):
            data = a.logs('prefix')
            part = data['raw'][0]['parts'][0]
            other = data['raw'][1]['parts'][0]
            self.assertEqual(part['source']['session'],other['source']['session'])
            for k in ('source','sink'):
                part[k][fault] = other[k][fault]
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                a.transfers('prefix',data)

    def test_link_must_exist_in_earlier_commitment(self):
        data = a.logs('purpose')
        data['frozen'][0]['admitted_ns'] += 1
        with self.assertRaisesRegex(ValueError,'prediction commitment'):
            a.transfers('purpose',data)

    def test_inventory_must_include_each_saved_result(self):
        data = a.logs('neighbor')
        data['stored'].pop()
        with self.assertRaisesRegex(ValueError,'missing result'):
            a.transfers('neighbor',data)

    def test_two_snapshots_cannot_share_wrong_opening(self):
        data = a.logs('follow')
        data['predictions'][0]['estimate']['operation_binding']['asof_ns'] += 1
        with self.assertRaisesRegex(ValueError,'observer identity'):
            a.follow(data)

    def test_unrelated_sql_effect_is_not_confirmation(self):
        data = a.logs('follow')
        data['consumer_final'][0]['operation'] = data['consumer_final'][1]['operation']
        with self.assertRaises(ValueError):
            a.follow(data)

    def test_cross_clock_offsets_do_not_affect_lead(self):
        data = a.logs('purpose')
        expected = a.transfers('purpose',data)
        for record in data['source']:
            record['local_ns'] += 10**17
        for row in data['raw']:
            for part in row['parts']:
                part['source']['local_ns'] += 10**17
        self.assertEqual(a.transfers('purpose',data),expected)

    def test_denied_sink_must_have_no_payload_on_reopen(self):
        data = a.logs('operand')
        row = next(r for r in data['sink_final'] if r['hit'] is None)
        row['hit'] = 1
        with self.assertRaisesRegex(ValueError,'wrong final SQL outcome'):
            a.policies('operand',data)

    def test_post_freeze_probe_must_not_enter_prediction_prefix(self):
        data = a.logs('dependency')
        data['prefix_sha'] = data['pins']['calls.jsonl']
        with self.assertRaisesRegex(ValueError,'policy freeze'):
            a.policies('dependency',data)


if __name__ == '__main__':
    unittest.main()
