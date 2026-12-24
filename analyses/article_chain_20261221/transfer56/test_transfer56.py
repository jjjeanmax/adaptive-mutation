"""Protocol controls with fabricated messages. These are not measurements."""
from copy import deepcopy
from unittest import TestCase
from run56 import distort, grid, observe, manifest, wire
from archive56 import as_recorded


def example():
    s = dict(key=['s','b','task','op',1,'slot',1],part=2,
             accounts=['x','y'],nonce='new',resource='key')
    op = dict(source='inside',field='content',channel=None,page=['key','value'],
              arg='value',product=['copy','value'])
    doc = dict(scope=s,journal=[[1,'open','x'],[2,'propose','y'],[3,'accept','y']])
    return dict(scope=s,work=op,posting=dict(scope=s,delta=[1,0],product=op['product']),
                sender=dict(doc,source='sender'),receiver=dict(doc,source='receiver'))


class TransferTest(TestCase):
    def test_archive_verifies_both_versions_and_preserves_live_manifest(self):
        live = manifest()
        stored = as_recorded(live, 56)
        self.assertEqual(live, manifest())
        for name, digest in (
            ('task_service.py', 'e33d2a6a044043c02c7da5060224675bc66ef8c7338824f7efbb82fb12c2e7e6'),
            ('task_replay.py', '4fde4e376bf6de056980b9cb82b3258479b3147728bfe5508dce77aaa8d510e0'),
        ):
            key = 'workflow_phase_review/' + name
            self.assertEqual(stored[key], digest)
            self.assertNotEqual(stored[key], live[key])
            for value in (stored[key], '0'*64):
                with self.assertRaises(ValueError):
                    as_recorded(dict(live, **{key:value}), 56)
        with self.assertRaises(ValueError):
            as_recorded(live, 99)

    def test_grid(self):
        self.assertEqual(len(set(map(wire,grid()))),600)
        self.assertIn('workflow_phase_review/task_transfer.py',manifest())

    def test_positive_and_missing(self):
        msg = example()
        self.assertEqual(observe(msg)['answers']['both'],['q0','q5'])
        self.assertEqual(observe(msg,exercise=True)['answers'],
                         dict(initial=['q0'],sender=['q5'],both=['q5']))
        for k in ('sender','receiver','posting','work'):
            result = observe(dict(msg,**{k:None}),exercise=True)
            self.assertFalse(result['automatic_defender_action_authorized'])
            self.assertGreater(len(result['answers']['both']),1)

    def test_counters_and_binding(self):
        for k in ('nonce','key','accounts','part','resource'):
            m = example()
            m['receiver'] = deepcopy(m['receiver'])
            m['receiver']['scope'][k] = True
            self.assertEqual(observe(m,exercise=True)['answers']['both'],['q0','q5'])
        for d in ([True,0],[1,1],[0,0]):
            m = example()
            m['posting']['delta']=d
            self.assertEqual(observe(m,exercise=True)['answers']['both'],['q0','q5'])

    def test_one_fault_and_shared_error(self):
        import json
        sample = json.loads(wire(example()))
        s = sample.pop('sender')
        for fault in ('old_nonce','one_wrong','sender_lag','receiver_lag','both_wrong'):
            msg = distort([s],[sample],['last'],fault)[0]
            answer = observe(msg,exercise=True)
            self.assertEqual(answer['answers']['both'],['q0'] if fault=='both_wrong' else ['q0','q5'])
        self.assertEqual(observe(dict(example(),label='q0'),exercise=True)['reason'],
                         'invalid_or_missing_work')
