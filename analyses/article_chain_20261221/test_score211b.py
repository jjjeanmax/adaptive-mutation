import unittest

import score211b as s


def record(d=10):
    control = [1,1,1,1,1,6,8,8,9,10,12,15,0]
    baseline = [1,2,3,7,2,6,8,9,10,d,12,14,1]
    conditional = [1,11,11,16,2,6,8,8,9,10,12,14,0]
    return control+baseline+conditional


class Verification(unittest.TestCase):
    def test_application(self):
        forecasts = {'baseline':[16,17],'conditional':[17,17]}
        used = {'control':[63,63],'baseline':[16,17],'conditional':[63,63]}
        rec = {'trace':s.t.coded([record()]),
               'ledger':{k:s.metrics.ledger(v,256) for k,v in used.items()},
               'emitted':{k:s.v.m.p.coded(v) for k,v in forecasts.items()},
               'applied':{k:s.v.m.p.coded(v) for k,v in used.items()}}
        groups = [(0,[(0,None,None),(1,None,None)])]
        got,w,_,extra = s.verify(rec,groups,0,forecasts)
        self.assertEqual(got,used)
        self.assertEqual(w['baseline'][0], (True,False,False))
        self.assertEqual(extra['baseline']['tied'],2)
        self.assertEqual(extra['conditional']['missing_late_issue'],2)
        rec['trace'] = s.t.coded([record(11)])
        self.assertEqual(s.verify(rec,groups,0,forecasts)[1]['baseline'][0],(True,True,False))
        rec['ledger']['conditional']['63'][1] += 1
        with self.assertRaises(ValueError):
            s.verify(rec,groups,0,forecasts)

    def test_inconsistent_times_and_packets(self):
        for index,value in ((0,-1),(12,1),(13+8,11),(13+9,9),(13+5,9),(26+12,1)):
            data = record()
            data[index] = value
            with self.assertRaises(ValueError):
                s.parse(data,0,0)


if __name__=='__main__':
    unittest.main()
