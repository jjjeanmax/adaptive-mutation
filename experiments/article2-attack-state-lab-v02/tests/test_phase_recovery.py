import unittest

from phase_recovery import RecoveryStream,recency
from phase_replay.recovery_fit import SOURCES,frames


NORMAL = [0,45,15,0]
CFG = dict(vocabulary=[NORMAL],relative=True)


class RecoveryTests(unittest.TestCase):
    def test_confirmed_group_only(self):
        lookup = {0:[tuple(NORMAL)]}
        events = [(.15+i*.005,j) for i,j in enumerate(NORMAL)]
        self.assertEqual(recency(events,.18,lookup,True)['normal_closed'],0.)
        closed = recency(events,.2,lookup,True)
        self.assertEqual(closed['normal_closed'],1.)
        self.assertEqual(closed['no_residual'],1.)
        self.assertNotIn('normal_pause200',recency(events+[(.19,5)],.2,lookup,True))
        self.assertEqual(recency(events[:-1],.2,lookup,True)['normal_closed'],0.)

    def test_residual_speed_and_no_time_proxy(self):
        samples = [(.05+i*.1,5) for i in range(7)]
        x = recency(samples,.85,{},True)
        self.assertAlmostEqual(x['relative_median'],2.)
        self.assertNotIn('relative_median',recency(samples,.85,{},False))
        slow = [(2*t,5) for t,_ in samples]
        self.assertAlmostEqual(recency(slow,1.7,{},True)['relative_median'],2.)
        self.assertEqual(recency(samples[:4],.85,{},True)['insufficient_gaps'],1.)

    def test_task_isolation_close_and_gap(self):
        state = RecoveryStream(**CFG)
        a,b = ('s','a'),('s','b')
        state.cut(a,.2,[(.15,5)],SOURCES)
        self.assertEqual(state.cut(b,.2,[],SOURCES)[1],'empty_window')
        self.assertEqual(state.history[b],[])
        self.assertEqual(state.cut(a,.4,[],dict(SOURCES,http=False)),({},'missing_source'))
        self.assertNotIn(a,state.history)
        for t in (.6,.8,1.):
            self.assertEqual(state.cut(a,t,[],SOURCES),({},'recovering'))
        self.assertEqual(state.cut(a,1.2,[],SOURCES)[1],'empty_window')
        state.close(a)
        self.assertNotIn(a,state.history)
        self.assertIn(b,state.history)

    def test_overlapping_and_fixed_agree(self):
        events = [(i*.019, (0,45,15,0,5)[i%5]) for i in range(157)]
        a = list(frames(events,CFG,[i*.2 for i in range(1,16)]))
        b = list(frames(events,CFG,[i*.05 for i in range(4,61)],dense=True))
        self.assertEqual(a,b[::4])
        self.assertEqual(a[:1],list(frames(events[:11],CFG,[.2])))

    def test_bad_timing(self):
        state = RecoveryStream(**CFG,dense=True)
        for t in (.2,.21):
            with self.assertRaises(ValueError):
                state.cut(('s','a'),.2,[(t,5)],SOURCES)
        with self.assertRaises(ValueError):
            state.cut(('s','a'),.4,[],SOURCES)


if __name__=='__main__':
    unittest.main()
