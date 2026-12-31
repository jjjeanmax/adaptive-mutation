import unittest

from phase_use_catalogue414 import compile_use, with_routine, ALL, Use


class UseTest(unittest.TestCase):
    def test_interwoven(self):
        def fn(x):
            return x[:2] if x[7] else (x[1],x[4])
        model = compile_use(fn)
        self.assertEqual(model.predict(0,0,constant=True),2|8)
        self.assertEqual(model.predict(4,4,constant=True),2)
        self.assertEqual(model.predict(4,0,constant=True),8)
        self.assertEqual(model.predict(4,0),2|8)
        self.assertEqual(model.predict(4,15),2|8)

    def test_type(self):
        f = compile_use(lambda x:not (x[2]>x[3]))
        self.assertEqual(f.predict(0,0,constant=True),4)
        self.assertEqual(f.predict(0,0),1|4)
        wrong = compile_use(lambda x:int(x[2]<=x[3]))
        self.assertEqual(wrong.predict(0,0),ALL)

    def test_unknown(self):
        f = compile_use(lambda x:bytes([9]))
        self.assertEqual(f.predict(15,9),ALL)
        self.assertEqual(f.predict(15,9,constant=True),ALL)
        with self.assertRaises(ValueError):
            compile_use(lambda x:['marker'])

    def test_constant_alias(self):
        f = compile_use(lambda x:x[:2])
        for h in range(16):
            self.assertEqual(f.predict(15,h,constant=True),2)
            self.assertEqual(f.predict(15,h),10)
            self.assertEqual(with_routine(f.predict(15,h)),11)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            Use((),())
        with self.assertRaises(ValueError):
            with_routine(False)
        m = Use((1,)*16,(1,)*16)
        for k,h in [(-1,0),(0,17),(True,0)]:
            with self.assertRaises(ValueError):
                m.predict(k,h)
        with self.assertRaises(ValueError):
            m.predict(1,2,constant=1)

    def test_loss_monotonicity(self):
        f = compile_use(lambda x:bytes(x[4:8]) if sum(x[6:])==2 else x[:2])
        for h in range(16):
            for k in range(16):
                for i in range(4):
                    for mode in (False,True):
                        less = f.predict(k,h,constant=mode)
                        more = f.predict(k|(1<<i),h,constant=mode)
                        self.assertEqual(more & ~less,0)
