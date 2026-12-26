from itertools import product
import unittest

from phase_buffer_lineage import Binding, Mandate, Transfer, estimate, TTL, ALL
from phase_buffer_local import prepare, local


class Prepared(unittest.TestCase):
    def setUp(self):
        self.b = Binding('s','task','request','buffer',1)
        self.m = Mandate(self.b,(0,1),2)

    def test_complete_table(self):
        def pair(x):
            return (x,1-x)
        for p,i,j,k,l in product(range(2),repeat=5):
            m = self.m._replace(rows=pair(p))
            a = Transfer('origin',self.b,6,pair(i),pair(j))
            b = Transfer('use',self.b,6,pair(k),pair(l))
            for flag,err in product((False,True),repeat=2):
                direct = estimate(self.b,m,a,b,start=4,at=6,exercise=flag,
                                  allow_routine_error=err)
                result = local(prepare(m),self.b,(i,j),(k,l),start=4,seen=6,
                               exercise=flag,allow_routine_error=err)
                self.assertEqual(direct.possible,result)

    def test_wrong_scope_and_time(self):
        table = prepare(self.m)
        for key in [self.b._replace(request='else'),self.b._replace(task='else'),
                    self.b._replace(page=True),self.b._replace(buffer='else')]:
            self.assertEqual(local(table,key,(0,1),(1,1),start=4,seen=6,exercise=True),ALL)
        for start,seen in [(1,3),(2,3),(3,3),(3,3+TTL),(False,6)]:
            self.assertEqual(local(table,self.b,(0,0),(0,0),start=start,seen=seen,
                                   exercise=True),ALL)

    def test_missing_and_invalid(self):
        self.assertIsNone(prepare(None))
        self.assertIsNone(prepare(self.m._replace(rows=(0,0))))
        for value in (None,(),[0,1],(0,2),(0.0,1),(0,True)):
            self.assertEqual(local(prepare(self.m),self.b,value,(0,0),start=4,seen=6,
                                   exercise=True),ALL)
