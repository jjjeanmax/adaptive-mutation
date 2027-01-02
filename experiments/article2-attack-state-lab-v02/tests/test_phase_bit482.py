import unittest

from phase_bit482 import History, METHODS, QUESTIONS, OneBit, mass_choice


class OneBitTests(unittest.TestCase):
    def setUp(self):
        jump={200:0,401:1,409:2,None:0}
        carry=[{op:(q,jump) for op in 'GO'} for q in (1,2,1)]
        lines=[[('O',200,0),('G',200,0)]]*8+[
               [('O',401,1),('G',200,1)],
               [('O',409,2),('G',200,2)]]
        self.m=OneBit(lines,carry)
        self.h=self.m.history('O')

    def test_initial_and_unchanged(self):
        h=History()
        for policy in QUESTIONS:
            self.assertIsNone(self.m.question(h,'O',policy))
        self.assertEqual(self.h,self.m.append(h,'O'))
        for method in METHODS:
            self.assertEqual(self.m.predict(self.h,'G',method,401,None),
                             self.m.predict(self.h,'G',method,None,None))

    def test_choose_by_mass(self):
        self.assertIsNone(mass_choice({200:(9,1,0,0,0,0),401:(3,2,0,0,0,0)}))
        self.assertEqual(mass_choice({200:(9,1,0,0,0,0),409:(1,4,0,0,0,0),
                                      401:(0,0,2,0,0,0)}),409)
        self.assertEqual(mass_choice({200:(1,0,0,0,0,0),409:(0,1,0,0,0,0)}),409)
        self.assertEqual(mass_choice({401:(3,0,0,0,0,0),409:(0,1,0,0,0,0),
                                      200:(0,0,2,0,0,0)}),200)

    def test_bit_is_not_a_label(self):
        self.assertEqual(self.m.question(self.h,'G','ask'),401)
        self.assertEqual(self.m.question(self.h,'G','fixed'),409)
        for method in ('direct','consensus'):
            self.assertEqual(self.m.predict(self.h,'G',method,401,True),2)
            self.assertEqual(self.m.predict(self.h,'G',method,401,False),1)
        self.assertEqual(self.m.predict(self.h,'G','direct',409,True),4)
        self.assertEqual(self.m.predict(self.h,'G','direct',409,None),1)

    def test_no_carry_over_or_current_code(self):
        later=self.m.append(self.h,'G')
        for method in METHODS:
            for bit in (True,False,None):
                self.m.predict(self.h,'G',method,401,bit)
                self.assertEqual(later,self.m.append(self.h,'G'))
        self.assertEqual(later,self.m.history('OG'))

    def test_exact_joint(self):
        rows=self.m._masses(self.h.prior,'O','G')
        for k,r in rows.items():
            for i,actual in enumerate(r):
                terms=[a*b for v,_,a in self.m.options(None,'O',k)
                       for _,q,b in self.m.options(v,'G',None) if q==i]
                self.assertAlmostEqual(sum(terms),actual)
        for bit in (True,False):
            weights=[sum(r[q] for k,r in rows.items() if (k==401)==bit)
                     for q in range(6)]
            answer=sum(1<<q for q,w in enumerate(weights) if w==max(weights))
            self.assertEqual(self.m.predict(self.h,'G','phase',401,bit),answer)

    def test_reply_validation(self):
        for h,k,b in [(History(),401,True),(self.h,None,False),
                      (self.h,401,1),(self.h,400,True)]:
            with self.assertRaises(ValueError):
                self.m.predict(h,'G','phase',k,b)
        with self.assertRaises(ValueError):
            self.m.question(self.h,'G','other')
        with self.assertRaises(ValueError):
            self.m.append(self.h,'unknown')


if __name__=='__main__':
    unittest.main()
