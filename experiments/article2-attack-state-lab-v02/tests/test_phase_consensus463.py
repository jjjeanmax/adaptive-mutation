import unittest

from phase_consensus463 import Interpreter, Monitor, make_step, union


class Consensus(unittest.TestCase):
    def test_receipt_only(self):
        monitor = Monitor(make_step(lambda h,o: {'G':1,'R':32}[o]))
        self.assertEqual(monitor.feed(None,'R',200),())
        monitor.feed(None,'G',200)
        for i in [1,0]:
            key = monitor.feed(i,None,200)
            self.assertEqual(key,(('G',1,False),('R',32,False)))
        monitor.finish()

    def test_mismatch_and_incomplete(self):
        monitor = Monitor(make_step(lambda h,o:1))
        monitor.feed(None,'R',200)
        with self.assertRaises(ValueError):
            monitor.feed(0,None,401)
        with self.assertRaises(ValueError):
            monitor.finish()
        with self.assertRaises(ValueError):
            monitor.feed(True,None,200)

    def test_previous_chain_only(self):
        monitor = Monitor(make_step(lambda h,o:{'O':4,'C':8,'H':16,'R':32}[o]))
        for o in 'OCHR':
            monitor.feed(None,o,200)
            self.assertEqual(monitor.feed(1,None,200)[0][2],o=='R')

    def test_missing_status(self):
        monitor = Monitor(make_step(lambda h,o:1 if not h or h[-1][1] is not None else 2))
        monitor.feed(None,'O',200)
        monitor.feed(0,None,200,drop=True)
        monitor.feed(None,'C',200)
        self.assertEqual(monitor.feed(0,None,200),(('C',2,False),))
        monitor.finish()

    def test_unanimity(self):
        key = (('R',32,True),('R',63,True))
        self.assertEqual(union(key),(63,32))
        for copies,last in [(19,32),(18,63)]:
            model = Interpreter()
            for source in (0,1):
                for i in range(20):
                    model.add(source,i%2,key,5 if i<copies else 0)
            self.assertEqual(model.issue(key)[0],(63,32,32,last))
            with self.assertRaises(ValueError):
                model.add(0,0,key,5)

    def test_one_family_and_disagreement(self):
        for other in (0,5):
            model=Interpreter()
            key=(('R',33,True),)
            for i in range(12):
                model.add(0,i,key,5)
                model.add(1,0,key,other)
            self.assertEqual(model.issue(key)[0][-1],33)

    def test_no_override_of_known_phase(self):
        model=Interpreter()
        for src in (0,1):
            for i in range(20):
                model.add(src,i,(('R',1,True),),5)
        self.assertEqual(model.issue((('R',1,True),))[0],(1,1,1,1))
        k=(('C',63,False),)
        self.assertEqual(model.issue(k)[0],(63,)*4)
        with self.assertRaises(ValueError):
            model.issue(())


if __name__=='__main__':
    unittest.main()
