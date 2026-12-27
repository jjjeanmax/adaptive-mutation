import json
import unittest
import score226c as s
from capture226c import Client, HERE, Task


class Tests(unittest.TestCase):
    def test_partial_and_tied(self):
        def row(at, token, through):
            return dict(time_s=at/1e9,actual_response_binding=dict(
                request_id=token,prior_session_id=through,server_session_id=token))
        jobs = (Task("s","a",1),Task("s","b",1))
        client = Client([row(4,"one","old"),row(5,"two","one"),row(7,"three","new")])
        self.assertIsNone(client.before(4,jobs,3,{"one"}))
        self.assertIsNone(client.before(5,jobs,4,{"one","two"}))
        self.assertIsNone(client.before(6,jobs,5,{"one","three"}))
        self.assertEqual(client.before(7,jobs,5,{"one","two"}).totals,(2,0))
        self.assertIsNone(client.before(8,jobs,7,{"one","two"}))
        self.assertEqual(client.before(9,jobs,8,{"one","two","three"}).totals,(2,1))

    def test_exclusion_not_same_as_wrong_singleton(self):
        self.assertEqual(s.measure(6,1,0),dict(n=1,correct=0,ambiguous=1,excluded=1,
            wrong=0,lost=1,changed=1,new_exclusion=1))
        self.assertEqual(s.measure(63,1,0)['correct'],0)
        self.assertEqual(s.measure(2,2,0)['new_exclusion'],0)

    def test_consistency(self):
        report = json.loads((HERE/'score226c.json').read_bytes())
        self.assertEqual(report['sealed'],s.LOCK)
        self.assertIsNone(report['delivery'])
        self.assertIsNone(report['corporate'])
        for arms in report['cells'].values():
            for v in arms.values():
                for kind,n in (('q',6),('run_',12)):
                    for key,value in v['all'].items():
                        self.assertEqual(value,sum(v[f'{kind}{j}'][key] for j in range(n)))
                self.assertEqual(sum(v.get(f'run_pairs_{i}',{}).get('n',0) for i in range(12)),524)
                self.assertEqual(v['first']['n'],93)
                self.assertEqual(sum(v['all'][k] for k in ('ambiguous','correct','wrong')),6088)
            self.assertEqual(arms['full']['pass_before_time'],[0,1])
            for name in ('none','alternate','full'):
                self.assertEqual(arms[name]['all']['lost'],0)
                self.assertEqual(arms[name]['all']['new_exclusion'],0)
            for name in ('constant','none','alternate'):
                self.assertGreater(arms['full']['all']['correct'],arms[name]['all']['correct'])
                self.assertGreater(arms['full']['pairs']['both'],arms[name]['pairs']['both'])
            for q in range(2,6):
                self.assertEqual(arms['full'][f'q{q}']['excluded'],arms['reference'][f'q{q}']['excluded'])

    def test_failures_kept(self):
        records = json.loads(s.c.FILE.read_bytes())['records']
        for mode in s.t.frozen.MODES:
            rows = [r for key,r in records.items() if key.endswith('/'+mode)]
            self.assertEqual(sum(r['counts'].get('fault',0) for r in rows),406)
            self.assertEqual(sum('none' in r['stopped'] for r in rows),8)
            self.assertEqual(sum('correlated' in r['stopped'] for r in rows),8)
            self.assertTrue(all('full' not in r['stopped'] for r in rows))
