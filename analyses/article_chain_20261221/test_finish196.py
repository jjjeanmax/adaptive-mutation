import unittest

from finish196 import HERE, Task, Row, count, packed, report, run


TASK = Task('service','session','version','scope','clock','operation')


class TimingTest(unittest.TestCase):
    def test_late_receipt_never_changes_earlier_outputs(self):
        rows = [Row(1,4,6,8), Row(2,5,7,9), Row(3,6,8,1)]
        notice, veto = run(TASK,rows,(3,6),'observed')
        self.assertEqual(notice,6)
        self.assertEqual(veto,[[False,False],[False,True],[False,True]])
        for fault in ('missing','foreign'):
            self.assertEqual(run(TASK,rows,(3,6),fault),(None,[[False,False]]*3))

    def test_no_following_request(self):
        self.assertEqual(run(TASK,[],(2,5),'observed'),(5,[]))

    def test_expiry_tie_and_cost_of_early_local_close(self):
        rows = [Row(1,2,2,2), Row(1,4,5,4)]
        table = {}
        count(table,'x',rows,(2,3),6,{'observed':run(TASK,rows,(2,3),'observed')},
              ((1,2),(0,8),None))
        worker = table['x']['worker']['observed']
        self.assertEqual(worker['received_stale'],2)
        self.assertEqual(worker['received_still_stale'],1)
        self.assertEqual(table['x']['client']['observed']['received_valid_withdrawn'],1)

    def test_evidence(self):
        result = report()
        self.assertEqual(packed(result)+b'\n',(HERE/'finish196.json').read_bytes())
        for arm, n in [('link',795),('registered',240),('sensor_gap',144)]:
            for endpoint in ('worker','client'):
                group = result['observations'][arm][endpoint]
                self.assertEqual(group['observed']['rows'],n)
                for fault in ('missing','foreign'):
                    bad = group[fault]
                    self.assertEqual(bad['notices'],0)
                    self.assertEqual(bad['received_still_stale'], bad['received_stale'])
