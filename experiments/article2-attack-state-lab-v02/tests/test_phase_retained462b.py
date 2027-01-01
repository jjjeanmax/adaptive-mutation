import unittest

from phase_retained462b import Ledger,forecast,learn


class RetainedTests(unittest.TestCase):
    def test_explicit_pairing_and_transfer_context(self):
        log = Ledger()
        self.assertEqual(log.begin('C'),())
        with self.assertRaises(ValueError):
            log.begin('G')
        log.finish(None)
        for op in 'HJHJHJ':
            self.assertEqual(log.begin(op),(('C',None),))
            log.finish(200)
        self.assertEqual(log.begin('R'),(('C',None),))
        self.assertEqual(len(log.recent),6)
        log.finish(200)
        log.begin('G')
        log.finish(None)
        self.assertEqual(log.prep,(('G',None),))
        with self.assertRaises(ValueError):
            log.finish(200)

    def test_no_use_of_current_or_future_codes_or_labels(self):
        line = [('G',200,0),('C',401,1),('O',200,2)]
        model = learn([line])
        one = list(forecast(model,line,1))
        other = [('G',200,5),('C',409,4),('O',401,0),('G',200,0)]
        self.assertEqual(one,list(forecast(model,other,1))[:3])
        self.assertEqual(one,list(forecast(model,line,2))[:2]+[one[2]])

    def test_frequency_marginal_and_ties(self):
        def row(code,q):
            return [('G',200,0),('C',code,0),('O',200,q)]
        a,b = row(401,2),row(200,0)
        model = learn([a,b])
        self.assertEqual(list(forecast(model,a,1))[-1][-1],5)
        self.assertEqual(list(forecast(model,a,None))[-1][-1],4)
        self.assertEqual(list(forecast(model,b,None))[-1][-1],1)
        self.assertEqual(list(forecast(learn([a,b,b]),a,1))[-1][-1],1)

    def test_full_path_matches_reference_on_unseen_and_short_histories(self):
        line = [('G',200,0),('C',401,1),('O',200,2),('H',200,4),('R',200,5)]
        model = learn([line])
        for x in (line,line[1:],line+line[::-1],[],[('X',404,0)]):
            one = list(forecast(model,x,None))
            self.assertTrue(all(v[0]==v[-1] for v in one))
        with self.assertRaises(ValueError):
            list(forecast(model,line,5))

    def test_position_without_kind_cannot_reset_preparation(self):
        states = []
        for op in 'CGH':
            m = Ledger()
            m.begin('O')
            m.finish(200)
            m.begin(op)
            m.finish(None,forget=True)
            states.append((m.recent,m.prep))
        self.assertEqual(len(set(states)),1)
        self.assertEqual(states[0][0][-1],(None,None))


if __name__=='__main__':
    unittest.main()
