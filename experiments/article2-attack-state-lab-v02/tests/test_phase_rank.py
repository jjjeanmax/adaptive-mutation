import json
import unittest

from phase_rank import RankedStream, projection
from phase_replay.rank_check import HERE, load, calls_for
from phase_replay.rank_fit import stretch, frames, SOURCES


class RankTests(unittest.TestCase):
    def setUp(self):
        self.model, self.cfg = load()['ranked']
        self.stream = RankedStream(**self.cfg)
        self.key = ('session','scope')

    def test_sizes_and_task_isolation(self):
        x = self.stream.cut(self.key,.2,[(.10,1),(.12,50)],SOURCES)
        y = self.stream.cut(('session','another'),.2,[(.10,4),(.12,47)],SOURCES)
        self.assertEqual(x,y)
        with self.assertRaises(ValueError):
            self.stream.cut(self.key,.4,[(.40,0)],SOURCES)
        with self.assertRaises(ValueError):
            self.stream.cut(self.key,.4,[(.30,1),(.29,0)],SOURCES)
        self.stream.close(self.key)
        self.assertEqual(self.stream.cut(self.key,.2,[],SOURCES),({},'empty_window'))
        self.assertTrue(self.stream.cut(('session','another'),.4,[],SOURCES)[0])

    def test_depth_and_clock(self):
        x = [(.04*i,k) for i,k in enumerate([10,0,45,15,0])]
        self.assertEqual(projection(x,3,.02),projection(x[-3:],3,.02))
        self.assertNotEqual(projection(x,5,.02),projection(x[-3:],5,.02))
        self.assertEqual(projection(x,5,.02),projection([(t*1.5,k) for t,k in x],5,.02))
        self.assertNotEqual(projection(x,5,.02),projection([(t,0) for t,_ in x],5,.02))
        with self.assertRaises(ValueError):
            RankedStream(depth=True,gap=.02)

    def test_rebuild_and_empty(self):
        flags = [dict(SOURCES,auth=False)]+[SOURCES]*6
        batch = list(frames([(.05,1),(1.15,1)],self.cfg,[.2*i for i in range(1,8)],flags))
        calls,answers = calls_for(self.model,batch)
        self.assertEqual([x[1] for x in batch],['missing_source']+['recovering']*4+
                         ['observed','empty_window'])
        self.assertEqual(calls[:5].tolist(),[6]*5)
        self.assertEqual(calls[-1],6)
        self.assertTrue(all(not d.probabilities for d in answers[:5]))
        self.assertAlmostEqual(sum(answers[-1].probabilities),1.)

    def test_only_arrived_observations(self):
        prefix = [(.1,0),(.12,45)]
        self.assertEqual(next(frames(prefix,self.cfg)),
                         next(frames(prefix+[(.20,15),(.22,0)],self.cfg)))
        x = self.stream.cut(self.key,.2,prefix,SOURCES)
        for k in range(2,6):
            row,status = self.stream.cut(self.key,k*.2,[],SOURCES)
        self.assertTrue(x[0])
        self.assertEqual((row,status),({},'empty_window'))

    def test_stretched_truth_never_enters_projection(self):
        source = [(.12,45),(.28,0)]
        a,ya,ends = stretch(source,[dict(time_s=.1,state=1)],1.5)
        b,yb,grid = stretch(source,[dict(time_s=.1,state=3)],1.5)
        self.assertEqual(len(ends),180)
        self.assertEqual(ends[-1],36.)
        self.assertEqual(a,b)
        self.assertEqual(ends,grid)
        self.assertNotEqual(ya,yb)
        self.assertEqual(ya['truth'][0]['time_s'],.1*1.5)

    def test_saved_denominators(self):
        data = json.loads((HERE/'rank_result.json').read_bytes())
        timing = json.loads((HERE/'rank_delivery.json').read_bytes())
        for p,row in data.items():
            n = 4320 if p=='r05' else 8640
            stats = row['methods']['ranked']
            self.assertEqual(stats['all']['n'],n)
            self.assertEqual(stats['accepted']['n'],n-stats['all']['ambiguous'])
            if p=='r05':
                continue
            self.assertEqual(stats['all']['confusion'],timing[p]['confusion'])
            self.assertEqual(row['faults']['intact'],row['faults']['payload'])
            for item in row['faults'].values():
                self.assertEqual(item['correct']+item['excluded']+item['ambiguous'],n)
