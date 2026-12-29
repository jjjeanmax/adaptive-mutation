import unittest

from phase_release_scope import Binding, Part, PAIR_SUMS
from phase_release_alternatives import Assessment, Options, review


class TestOptions(unittest.TestCase):
    def setUp(self):
        self.b = Binding(17,3,7,13,11)
        self.a = PAIR_SUMS
        self.d = tuple(tuple(x*(-1)**i for i,x in enumerate(r)) for r in self.a)
        self.options = Options(self.b,(self.a,self.d),False)

    def evaluate(self,first,last,*,options=None,current=None,complete=True):
        return review(self.b if current is None else current,
                      (Part(self.b,0,first),Part(self.b,1,last)),
                      self.options if options is None else options,complete=complete)

    def test_summary_choices(self):
        for v in (self.a,self.d):
            self.assertEqual(self.evaluate(v,v[::-1]),Assessment('summary','within',4,1))

    def test_combined(self):
        self.assertEqual(self.evaluate(self.d,self.a),Assessment('complete','outside',8,0))

    def test_combined_permitted(self):
        v = self.evaluate(self.a,self.d,options=self.options._replace(allow_full=True))
        self.assertEqual(v,Assessment('complete','within',8,0))

    def test_neither_complete_nor_permitted(self):
        v = self.evaluate(self.a,self.a[:2]+self.d[2:])
        self.assertEqual(v,Assessment('unknown','outside',6,0))

    def test_not_any_rank_four(self):
        e = self.a[:1]+self.d[1:]
        self.assertEqual(self.evaluate(e,e),Assessment('unknown','outside',4,0))

    def test_incomplete(self):
        for flag in (1,False,None):
            self.assertEqual(self.evaluate(self.a,self.a,complete=flag),Assessment())
        self.assertEqual(self.evaluate(self.a,self.a,current=self.b._replace(task=3)),Assessment())

    def test_untrusted_option(self):
        for opts in (self.options._replace(bases=()), self.options._replace(allow_full=1),
                     self.options._replace(bases=((self.a[0],)*4,)), tuple(self.options),
                     self.options._replace(binding=self.b._replace(recipient=3))):
            self.assertEqual(self.evaluate(self.a,self.d,options=opts),Assessment())
