from unittest import TestCase
from compare import compare, load, SEALS, table


class Proposals(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policies = table()
        cls.rows = {node:load(node) for node in SEALS}
        cls.data = {node:dict(compare(rows,cls.policies)) for node,rows in cls.rows.items()}

    def test_support(self):
        for node,report in self.data.items():
            self.assertEqual(len(report),4*7*4*2)
            for (policy,history,variant,step), counts in report.items():
                self.assertEqual(sum(counts),2400)
                self.assertEqual(counts[-1],0 if node == 'observed' else 48)
                if policy in ('PI_obs','Prule') or (policy=='PI_phase' and history=='none'):
                    self.assertEqual(counts[0]+counts[-1],2400)

    def test_different_moments(self):
        for node,report in self.data.items():
            early = report['PI_phase','both','both',0]
            late = report['PI_phase','both','both',1]
            self.assertEqual(early[1],0)
            self.assertEqual(late[1],114 if node=='observed' else 120)
            self.assertLess(late[0],early[0])
            self.assertGreater(late[2],early[2])

    def test_same_packet_two_tasks(self):
        i = (26-1)*4+2
        a,b = self.rows['observed'][i:i+2]
        self.assertEqual(a['key'][:2],b['key'][:2])
        self.assertNotEqual(a['key'][2],b['key'][2])
        self.assertEqual(a['age'],b['age'])
        self.assertEqual(a['age'],10946711)
        for r,q,choice in ((a,'q5','aE'),(b,'q3','aS')):
            self.assertEqual(r['answers']['both'],['q0'])
            self.assertEqual(r['labels'],['q0',q])
            self.assertEqual(self.policies['PI_phase','both'][(q,)],choice)
