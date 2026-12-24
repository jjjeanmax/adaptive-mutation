import unittest

from fresh90 import pair,load,PIN,GapStream,SOURCES


def event(t,at):
    return dict(occurred_s=t,received_s=at,source='auth',success=True)


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lex,models = load(PIN)
        cls.model = models['robust']

    def answer(self,events,flags=SOURCES):
        state = GapStream(self.lex)
        key = ('local','task')
        pair(state,self.model,key,.2,events,SOURCES)
        return pair(state,self.model,key,.25,[],flags)

    def test_age_both_clocks(self):
        a,b = self.answer([event(.04,.06)])
        self.assertEqual(a.reason,'empty_window')
        self.assertTrue(b.probabilities)
        self.assertEqual(self.answer([event(.04,.049)])[1].reason,'empty_window')
        self.assertTrue(self.answer([event(0.,.05)])[1].probabilities)

    def test_never_fill_missing_source_or_overage(self):
        self.assertEqual(self.answer([event(.04,.06)],dict(SOURCES,http=False))[1].reason,
                         'missing_source')
        state = GapStream(self.lex)
        for t,events in [(.2,[event(.04,.15)]),(.25,[]),(.05*6,[])]:
            _,b = pair(state,self.model,('local','task'),t,events,SOURCES)
        self.assertEqual(b.reason,'empty_window')

    def test_cannot_join_different_events(self):
        state = GapStream(self.lex)
        for t,events in [(.2,[event(.06,.08),event(.01,.12)]),(.25,[]),(.05*6,[])]:
            _,b = pair(state,self.model,('local','task'),t,events,SOURCES)
        self.assertEqual(b.reason,'empty_window')
