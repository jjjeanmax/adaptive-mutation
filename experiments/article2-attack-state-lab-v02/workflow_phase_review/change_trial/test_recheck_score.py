"""Second-tick uncertainty is immutable even when later responses restore a singleton."""
from copy import deepcopy
from unittest import TestCase
from . import eve_recheck_score as audit


class RenewalTest(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = audit.load()

    def test_controlled_recovery(self):
        report = audit.score(*self.data)
        self.assertEqual(report, audit.a.run.parse((audit.ROOT/'summary.json').read_bytes()))
        for mode,active in [('both',42),('no_work',39),('no_right',48),('foreign_right',39)]:
            records = report['live']
            third = records[mode+'/renewal/probe']
            self.assertEqual(third['active'],active)
            self.assertEqual(third['active_on_time'],42 if mode=='both' else 0)
            self.assertEqual(third['new_q0'],third['active_on_time'])
            self.assertEqual(third['ended_q0']+third['revoked_q0']+third['late'],0)
            self.assertEqual((third['notified'],third['false_notices']),(60,0))
            for suffix in ('/estimate/probe','/use/inspect','/renewal/strict'):
                self.assertEqual(records[mode+suffix]['active_q0'],0)

    def test_cannot_backdate_a_recovered_answer(self):
        *rows,uses = self.data
        for field in ('available_ns','received_ns','issued_ns','tick_ns','decisions','sources'):
            example = deepcopy(uses[0])
            example['renewal'][field] = 0
            with self.assertRaises(ValueError):
                audit.score(*rows,[example,*uses[1:]])

    def test_stale_and_modified_confirmations(self):
        calls,_,grants,*_ = self.data
        client = audit.a.p.readback(('fixture',calls[0]['reply']['session'],'one','pages','clock',
                                     calls[0]['reply']['task']),calls[0])
        row = grants[6]
        def check(data):
            return audit.retry.confirmed(client,grants[4],row['request']['nonce'],data,
                                         row['sent_ns'],row['arrived_ns']+1)
        self.assertIn(check(row),('accepted','withdrawn'))
        self.assertEqual(check(grants[7]),'mismatch')
        self.assertEqual(check(dict(row,sent_ns=0)),'outside_window')
        for field,value in (('revoked',1),('operation','wrong'),('scope',''),('version',True)):
            self.assertEqual(check(dict(row,reply=dict(row['reply'],**{field:value}))),'mismatch')
