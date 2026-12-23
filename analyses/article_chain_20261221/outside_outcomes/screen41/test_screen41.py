from unittest import TestCase
import json

from screen41 import SNAPSHOT, observations, verify


class Fledge(TestCase):
    def setUp(self):
        self.data = json.loads(SNAPSHOT.read_text(encoding='utf-8'))
        self.a,self.b = self.data['pair']

    def test_comparison(self):
        report = verify(self.data)
        left,right = report['observed']
        self.assertEqual(left['gates'],right['gates'])
        self.assertEqual(left['gates'],dict([('review-gate','success'),('approval-line','success')]))
        self.assertEqual([x['reviewers'] for x in (left,right)],[1,1])
        self.assertTrue(left['same_account'])
        self.assertFalse(right['same_account'])
        self.assertEqual(report['approval_account_merged'],[True,True])
        self.assertEqual([x['order_lead_s'] for x in (left,right)],[[655],[17543,590]])
        self.assertEqual([x['gate_lead_s'] for x in (left,right)],[[2048,633],[17383,17347]])
        self.assertEqual(right['delegation_lead_s'],[589])
        self.assertEqual(report['after_s'],{7444718307:148,7444857563:729,7449540497:785})

    def test_restoration(self):
        result = verify(self.data)
        self.assertEqual(result['restored_paths'],5)
        self.assertFalse(result['restored_tree'])
        self.assertEqual(result['elapsed_s'],19476)

    def test_wrong_blob(self):
        self.b['current'][2] = 'a'*40
        with self.assertRaisesRegex(ValueError,'restoration'):
            verify(self.data)

    def test_later_or_equal_time_excluded(self):
        expected = observations(self.a)
        self.a['actor'] = 'A'
        self.a['reviews'][-1].update(account='A',at=self.a['time'])
        self.a['gates'][-1].update(result='failure',at=self.a['time'])
        self.a['comments'] = [c for c in self.a['comments'] if c['kind']=='order']
        self.assertEqual(observations(self.a),expected)

    def test_edited_approval_excluded(self):
        self.a['comments'][1]['updated'] = self.a['time']
        self.assertFalse(observations(self.a)['order'])

    def test_nominal_signer_is_not_reviewer(self):
        self.a['comments'][1]['account'] = 'A'
        self.assertFalse(observations(self.a)['same_account'])

    def test_report_not_causal(self):
        self.a['comments'][-1]['created'] = self.a['time']
        with self.assertRaisesRegex(ValueError,'later reports'):
            verify(self.data)
