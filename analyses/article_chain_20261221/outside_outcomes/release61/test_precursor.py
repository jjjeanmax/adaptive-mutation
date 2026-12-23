import unittest

from precursor import prior_starts, replay, S, ns


class Earlier(unittest.TestCase):
    def setUp(self):
        self.row = dict(commit='c', branch='main', run=20, attempt=1,
                        workflow='pypi', start='2026-10-01T22:01:05Z')
        self.tick = ns(self.row['start'])+S

    def select(self, rows, delta=0, assumption=(0,0)):
        return prior_starts('c','main',10,self.tick+delta,rows,assumption)

    def test_strict_clock_and_missing_delivery(self):
        self.assertEqual(self.select([self.row],assumption=None),[])
        for d,k in ((0,0),(60,0),(0,5),(600,5)):
            self.assertEqual(self.select([self.row],(d+2*k)*S-1,(d,k)),[])
            self.assertEqual(self.select([self.row],(d+2*k)*S,(d,k)),[20])

    def test_only_other_matching_workflow(self):
        for change in (dict(commit='other'),dict(branch='dev'),dict(run=10),
                       dict(attempt=2),dict(workflow='cli')):
            self.assertEqual(self.select([dict(self.row,**change)]),[])
        self.assertEqual(self.select([self.row,dict(self.row,run=12)]),[12,20])

    def test_history(self):
        runs = replay()
        self.assertEqual({k for k,g in runs.items() if not g['listed']},
                         {'0.5.135','0.5.139','0.5.140','0.5.144'})
        self.assertEqual(len(runs),17)
        for key in ('assume0','assume60','skew5'):
            self.assertEqual({k for k,r in runs.items() if r['views'][key]['either']!=6},
                             {'0.5.126','0.5.144'})
            self.assertEqual({k for k,r in runs.items() if r['views'][key]['unique_or_registry']!=6},
                             {'0.5.126','0.5.134','0.5.144'})
        self.assertEqual(sum(r['views']['assume600']['either'] for r in runs.values()),43)
        self.assertFalse(any(g['views']['recorded']['either'] for g in runs.values()))
