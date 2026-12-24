import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiments'/'article2-attack-state-lab-v02'))
import couple109 as trial
from paired109 import independent
from verify_couple109 import histories
from test_parallel109 import evt


def pair():
    events=[]
    for i in range(1,51):
        t=i/1000
        events.append(dict(source='auth',success=True,occurred_s=t,received_s=t))
        events.append(dict(evt(t+.00001),method='POST'))
    return [dict(events=events),dict(events=[])]


class Checked(unittest.TestCase):
    def test_exact_cut(self):
        rows=[dict(events=[evt(t) for t in (.1,.2,.3,24)]),dict(events=[])]
        batches,flips=trial.packets(0,rows,'unchanged')
        self.assertEqual([len(x) for x in batches[:4]],[1,1,0,1])
        self.assertEqual(flips,{0:False,1:False,2:False})

    def test_controls(self):
        for mode in ('unchanged','checked','correlated'):
            streams,totals=histories(pair(),0,mode)
            self.assertEqual(totals['seen'],100)
            self.assertEqual(totals['lost_correct'],totals['lost_moved'])
            self.assertEqual(len(streams[1]),totals['kept_moved'])
            if mode=='checked':
                self.assertGreater(totals['lost_moved'],0)
            else:
                self.assertEqual(totals['lost_moved'],0)
            if mode=='correlated':
                self.assertGreater(len(streams[1]),0)
                self.assertEqual(len(streams[1])%2,0)

    def test_independent_mask(self):
        batches,flips=trial.packets(0,pair(),'checked')
        obs=trial.Checked(0)
        obs.intake(4,batches[0])
        self.assertEqual(obs.skipped,independent(batches[0]))
        self.assertEqual(obs.totals(flips),histories(pair(),0,'checked')[1])

    def test_same_direction_when_correlated(self):
        _,flips=trial.packets(0,pair(),'correlated')
        self.assertTrue(any(flips.values()))
        self.assertTrue(all(flips[i]==flips[i+1] for i in range(0,len(flips),2)))
