"""No execution, archive or external data access is needed for these checks."""
import json
from pathlib import Path
import unittest

import clock132 as c
from clock132 import Counter, MS


class ClockScopeTests(unittest.TestCase):
    def test_left_limit_and_repeat_label(self):
        ref = c.reference([dict(time_s=t,state=q) for t,q in
                           ((0,1),(.2,2),(.215,2),(.225,3))])
        self.assertEqual(ref[1],[1,2,3])
        self.assertEqual(c.outcome(ref,225*MS,(200*MS,199*MS,-1)), (3,'before',2,True))
        self.assertEqual(c.outcome(ref,220*MS,(215*MS,200*MS,-1)), (2,'seen',0,False))
        self.assertEqual(c.outcome(ref,220*MS,(215*MS,199*MS,-1)), (2,'without',0,False))
        with self.assertRaises(ValueError):
            c.reference([dict(time_s=0,state=1),dict(time_s=0,state=2)])

    def test_multiple_changes_and_unchanged_final_label(self):
        ref = [0,205*MS,210*MS],[1,2,1]
        old = c.outcome(ref,225*MS,(200*MS,190*MS,-1))
        new = c.outcome(ref,225*MS,(215*MS,190*MS,-1))
        report = c.row(old,new)
        self.assertEqual((report['steps25'], report['diff25'],report['before_to_without']),
                         (2,0,1))

    def test_newest_occurrence_distinct_from_last_receipt(self):
        service = [(.18,170*MS),(.185,155*MS),(.2,190*MS)]
        clients = [[175*MS,190*MS,195*MS],[]]
        mask = [(False,False),(True,False)]
        grid = [225*MS,275*MS]
        self.assertEqual(list(c.prefixes(service,clients,mask,grid,25)),
                         [(200*MS,170*MS,175*MS),(250*MS,190*MS,175*MS)])
        self.assertEqual(list(c.prefixes(service,clients,mask,grid,10))[0],
                         (215*MS,190*MS,195*MS))
        with self.assertRaises(ValueError):
            list(c.prefixes(service,clients,mask[:1],grid,25))

    def test_no_loss_of_observation_at_later_cut(self):
        row = c.row((4,'before',1,True),(4,'seen',0,False))
        self.assertEqual(row['before_to_seen'],1)
        with self.assertRaises(ValueError):
            c.row((4,'seen',0,False),(4,'without',0,False))

    def test_population_and_hashes(self):
        result = json.loads((c.HERE/'clock132_result.json').read_bytes())
        self.assertTrue(result['posthoc'])
        self.assertFalse(result['task_link_verified'])
        for name,value in result['sha256'].items():
            if not name.endswith('.gz'):
                self.assertEqual(c.digest(c.HERE/name),value)
        for name,(_,pin,size,seconds,_) in c.SCHEDULES.items():
            self.assertIn(pin,result['sha256'].values())
            for mode in c.MODES:
                records = result['data'][name][mode]
                self.assertEqual(records['all']['all']['n'],size*(seconds*20-4))
                for profile in records.values():
                    grand = Counter()
                    for phase,offsets in zip(profile['phases'],profile['by_offset'],strict=True):
                        self.assertEqual(len(offsets),4)
                        partial = sum((Counter(v) for v in offsets),Counter())
                        self.assertEqual(Counter(phase),partial)
                        grand.update(partial)
                        for data in offsets:
                            line = Counter(data)
                            for lead in ('ms25_', 'ms10_'):
                                self.assertEqual(sum(line[lead+s] for s in c.STATES),line['n'])
                            for s in c.STATES:
                                self.assertEqual(sum(line[s+'_to_'+q] for q in c.STATES),
                                                 line['ms25_'+s])
                                self.assertEqual(sum(line[q+'_to_'+s] for q in c.STATES),
                                                 line['ms10_'+s])
                    self.assertEqual(Counter(profile['all']),grand)
                if name == 'r06':
                    slow = records['slower_agent']['phases'][2]
                    self.assertEqual([slow[k] for k in ('n','steps25','steps10','ms10_seen')],
                                     [6611,82,27,6295])
                    self.assertEqual(sum((Counter(v['all']) for k,v in records.items()
                                          if k!='all'), Counter()),Counter(records['all']['all']))


if __name__ == '__main__':
    unittest.main()
