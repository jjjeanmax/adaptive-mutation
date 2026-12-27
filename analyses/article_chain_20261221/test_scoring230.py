import json
from pathlib import Path
import unittest

import score230 as s


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((s.HERE/'score230.json').read_bytes())

    def test_locked(self):
        self.assertEqual(self.doc['script'], s.a.c.digest(Path(s.__file__)))
        self.assertEqual(self.doc['records'], s.LOCK)
        self.assertEqual(self.doc['previous'], s.old.LOCK)
        self.assertIsNone(self.doc['corporate'])
        self.assertIsNone(self.doc['original_delivery'])

    def test_exact_refinement(self):
        for mask in range(1,64):
            self.assertEqual(s.narrowed(mask,False),mask)
            self.assertEqual(s.narrowed(mask,True),16 if mask==49 else mask)

    def test_source_controls(self):
        for mode, extras, errors in [('clean',11,3), ('both_bursts',10,2)]:
            records = self.doc['controls']
            self.assertEqual(records[mode+'/transfer/tied']['changed'],0)
            self.assertEqual(records[mode+'/transfer/interior']['new_correct'],extras)
            self.assertEqual(records[mode+'/transfer/all']['new_exclusions'],0)
            self.assertEqual(records[mode+'/subtype/all']['differs'],0)
            self.assertEqual(records[mode+'/absent/all']['changed'],0)
            self.assertEqual(records[mode+'/generic/all']['new_exclusions'],errors)

    def test_not_all_individual_runs_pass(self):
        full = self.doc['full_runs']
        self.assertEqual(len(full),8)
        for key, runs in full.items():
            row = self.doc['stats'][key]
            self.assertEqual(len(runs),4)
            self.assertEqual(sum(all(q['missing']==q['excess']==0 for q in run)
                                 for run in runs), row['full_pass'])
            self.assertEqual(row['full_pass'], int('/65536/' in key))
            self.assertEqual(row['passed']==list(s.Q), '/65536/' in key)
            for run in runs:
                for q in run:
                    self.assertEqual(q['excess'],max(0,q['excluded']-q['n']//20))
                    self.assertEqual(q['missing'],max(0,(4*q['n']+4)//5-q['right']))

    def test_strict_time_in_audit(self):
        ts=[0,1,2,3,4,5,6]
        self.assertTrue(s.prior.timing(ts,ts)[1])
        self.assertFalse(s.prior.timing(ts,[0,1,2,3,3,4,6])[1])
        self.assertFalse(s.prior.timing(ts[:-1]+[250000000],ts)[1])

    def test_archive_join_ignores_future(self):
        req=dict(source='http', request_id='r', method='POST', target='svc',
                 session_binding_status='actual_server_request_session',
                 server_session_before_id='a', server_session_after_id='b',
                 target_scope_id='svc', received_s=4)
        flow=dict(req, source='flow', downstream_request_id='x', bytes=30)
        peer=dict(req, target='peer', request_id='x', bytes=30, status=200)
        for extra in ([], [dict(flow,received_s=5)], [dict(peer,received_s=5)]):
            self.assertEqual(s.evidence([req,flow,peer]+extra),{'r'})
        for extra in ([flow,peer,peer], [peer,flow,flow],
                      [dict(flow,server_session_after_id='c'),peer],
                      [flow,dict(peer,bytes=29)], [flow,dict(peer,status=404)],
                      [flow,dict(peer,received_s=5)]):
            self.assertFalse(s.evidence([req]+extra))
