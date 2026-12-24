import unittest

from score90 import false_routine,streams,ns
from measure90 import SOURCES,load,PIN,GapStream,infer


class TestAssessment(unittest.TestCase):
    def test_not_yet_received_and_old_record(self):
        r = dict(segments=[(0,0,ns(.1)),(ns(.1),1,ns(.35)),(ns(.35),3,ns(.6))],
                 cuts=[ns(x) for x in (.2,.25,.30,.35,.4)],calls=[0]*5,labels=[1,1,1,1,3],
                 received=[ns(.17),ns(.20),ns(.38)],occurred=[ns(.08),ns(.11),ns(.36)])
        a = false_routine([r])
        self.assertEqual(a[1]['no_new_observation'],1)
        self.assertEqual(a[3]['no_new_observation'],0)
        self.assertEqual(sum(v['n'] for v in a),2)

    def test_intervention_does_not_read_labels(self):
        rows = [dict(occurred_s=i*.01,received_s=i*.01+.0001,source='auth',success=True)
                for i in range(100)]
        r = dict(events=rows,source_status={s:'available' for s in SOURCES})
        for mode in ('burst','joint','jitter','delay','loss'):
            a = next(streams([r],mode))[2]
            b = next(streams([dict(r,truth=[1,2],scenario=0)],mode))[2]
            self.assertEqual(a,b)
            if mode in ('loss','burst'):
                self.assertEqual(len(a),90)

    def test_frozen_returns_complete_set_when_evidence_missing(self):
        words,models = load(PIN)
        state = GapStream(words)
        key = ('1','a')
        for d in infer(state,models,key,.2,[],SOURCES):
            self.assertEqual(d.reason,'empty_window')
            self.assertEqual(d.possible,tuple(range(6)))
        for d in infer(state,models,key,.25,[],dict(SOURCES,flow=False)):
            self.assertEqual(d.reason,'missing_source')
            self.assertEqual(d.probabilities,())
