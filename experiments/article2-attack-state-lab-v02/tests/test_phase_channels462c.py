import unittest

from phase_channels462c import ARMS,ABSENT,CLEAR,CODE,channel,train,predict,Replay,possible
from phase_retained462b import learn,forecast


class ChannelTests(unittest.TestCase):
    def test_return_cannot_relabel_previous_opening(self):
        prefix = [(1,None,'G',200),(2,None,'O',401)]
        extend = prefix + [(3,0,None,200),(4,None,'C',200)]
        a = possible(prefix)
        b = possible(extend)
        self.assertEqual(a,{1:{0,1},2:{0,1}})
        self.assertEqual(b,{**a,4:{0}})
        with self.assertRaises(ValueError):
            possible(prefix+[(2,0,None,200)])

    def setUp(self):
        self.line = [('G',200,0),('C',401,1),('O',200,2),('C',200,3),
                     ('H',200,4),('J',200,4),('R',200,5)]*3
        self.model = train([self.line])

    def test_loss_counts_and_common_positions(self):
        for start in range(20):
            for mode in ('block_code','block_delete','mixed'):
                slots = [channel(mode,i,start) for i in range(40)]
                self.assertEqual(slots.count(CLEAR),32)
                if mode=='mixed':
                    self.assertEqual(slots.count(CODE),4)
                    self.assertEqual(slots.count(ABSENT),4)
                self.assertEqual([x!=CLEAR for x in slots],
                                 [channel('block_code',i,start)!=CLEAR for i in range(40)])
        with self.assertRaises(ValueError):
            channel('unseen',0,0)

    def test_previous_models_match_and_deletion_recovers_legacy_probe(self):
        base = learn([self.line])
        for offset,mode in ((None,'full'),(4,'loss')):
            old = list(forecast(base,self.line,offset))
            fresh = list(predict(self.model,self.line,mode,12))
            self.assertEqual([(v[2],v[4]) for v in old],[(v[0],v[2]) for v in fresh])
        compressed = list(predict(self.model,self.line,'delete',15))
        self.assertEqual([v[0] for v in old],[v[2] for v in compressed])

    def test_absence_has_no_position_or_symbol_in_future(self):
        keep = [r for i,r in enumerate(self.line) if channel('block_delete',i,3)!=ABSENT]
        masked = list(predict(self.model,self.line,'block_delete',3))
        self.assertEqual([x for i,x in enumerate(masked) if channel('block_delete',i,3)!=ABSENT],
                         list(predict(self.model,keep,'full',0)))

    def test_unknown_code_is_never_reconstructed_from_current_label(self):
        forged = list(self.line)
        forged[4] = ('H',409,2)
        original = list(predict(self.model,self.line,'loss',0))
        self.assertEqual(original,list(predict(self.model,forged,'loss',0)))
        self.assertEqual(original[4],list(predict(self.model,forged,'full',0))[4])

    def test_ledger_separates_same_slot_different_starts(self):
        left,right = Replay(self.model),Replay(self.model)
        for state in (left,right):
            state.commit('O',200)
        left.commit('C',None)
        right.commit('G',None)
        self.assertEqual(left.blind.prep,right.blind.prep)
        self.assertNotEqual(left.known.prep,right.known.prep)
        first = left.probe('C')
        for op in 'GORJX':
            left.probe(op)
        self.assertEqual(first,left.probe('C'))
        self.assertEqual(len(first),len(ARMS))

    def test_consecutive_code_gaps_challenge_single_gap_training(self):
        # A pair of missing adjacent codes was never generated in the
        # five offsets. The compatible training prefix is still unique.
        sample = [('C',401,1),('G',200,1),('O',401,2)]
        slot,typed,retain = list(predict(train([sample]),sample,'block_code',0))[-1]
        self.assertEqual((slot,typed,retain),(63,63,4))


if __name__=='__main__':
    unittest.main()
