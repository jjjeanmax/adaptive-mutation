"""Agreement, deletion, and invariance to current receipt."""
import unittest
from phase_request_service_history import Context, descriptions
from phase_request_service_agreement import Options, Observer, robust, common
from phase_request_series import Link
from test_phase_request_recurrence import item


class AgreementTest(unittest.TestCase):
    def test_conflicting_projection_blocks(self):
        for evidence in ((1,1,1,16),(1,16,16,63),(63,63,16,16)):
            self.assertFalse(common(evidence))
        self.assertTrue(common((63,16,16,63)))

    def test_each_past_observation_removed_individually(self):
        tail = tuple(('GET',200+i,True) for i in range(6))
        ctx = Context('POST',tail)
        table = {k:(16,) for k in descriptions(ctx) if len(k[-1])==6}
        self.assertEqual(robust(table,ctx),Options(16,63,63))
        for i in range(6):
            sub = Context('POST',tail[:i]+tail[i+1:])
            table.update({k:(16,) for k in descriptions(sub) if len(k[-1])==5})
        self.assertEqual(robust(table,ctx),Options(16,16,16))
        del table['joint','POST',(),tail[:2]+tail[3:]]
        self.assertEqual(robust(table,ctx),Options(16,63,63))

    def test_preserve_known_and_ambiguous_alternatives(self):
        ctx = Context('GET',(('GET',200,True),)*2)
        table = {k:(1,) for k in descriptions(ctx)}
        for prior,expected in (((63,63,63),1),((63,16,63),63),((16,16,63),16),
                               ((17,1,16),17),((1,1,1),1)):
            owner = Observer(table)
            for i in range(2):
                owner.issue(i,(item(i),),((63,63,63),),complete=True)
                self.assertTrue(owner.close((Link(str(i),'a'),),{str(i):200},verified=True))
            result, = owner.issue(2,(item(2),),(prior,),complete=True)
            self.assertEqual(result.conditional,expected)
            self.assertEqual(result.previous,prior[0])

    def test_unverified_closure_does_not_enter_history(self):
        h = Observer({})
        h.issue(1,(item(1),),((63,63,63),),complete=True)
        self.assertFalse(h.close((Link('1','a'),),{'1':200},verified=False))
        self.assertEqual(h.issue(2,(item(2),),((1,1,1),),complete=True),((63,63),))

    def test_invalid_prior_still_answers(self):
        h = Observer({})
        self.assertEqual(h.issue(1,(item(1),),((16,63,63),),complete=True),((63,63),))
        self.assertFalse(h.history.valid)
