import unittest

from phase_request_dependence import Contract, Grid, Dependence, Finding
from phase_request_once import Work
from phase_request_history import ALL, LIMIT


class DependenceTests(unittest.TestCase):
    def setUp(self):
        self.a = Work('s','t',1,'a',0,2)
        self.b = Work('s','t',1,'b',1,3)
        self.values = tuple(i//4 for i in range(16))
        self.plan = Contract(self.a,'b',1,self.values,2,LIMIT+100)
        self.grid = Grid(self.a,'b',1,self.values,3)

    def prepare(self, plan=None, grid=None, verified=True):
        return Dependence(plan or self.plan,grid or self.grid,1,4,verified=verified)

    def take(self, observer, field=None, at=10, current=True):
        return observer.take(self.a, field or self.b, 3, 3, 6, at, 3, current=current)

    def test_strict_scope_age_and_replay(self):
        for at in (6,LIMIT+1,True):
            self.assertEqual(self.take(self.prepare(), at=at),Finding())
        for field in (self.b._replace(task='other'),self.b._replace(service=0),
                      self.b._replace(resource=0),self.b._replace(version=True)):
            obs = self.prepare()
            self.assertEqual(self.take(obs,field),Finding())
            self.assertEqual(self.take(obs),Finding())
        obs = self.prepare()
        self.assertEqual(self.take(obs),Finding(1,1,True,3))
        self.assertEqual(self.take(obs),Finding())
        self.assertEqual(self.take(self.prepare(verified=False)),Finding())
        self.assertEqual(self.take(self.prepare(),current=False),Finding())

    def test_unavailable_or_malformed(self):
        for item in (self.grid._replace(first=self.a._replace(task='other')),
                     self.grid._replace(cells=self.values[:-1]),
                     self.grid._replace(cells=(False,)+self.values[1:]),
                     self.grid._replace(received=4),self.grid._replace(received=0)):
            self.assertEqual(self.take(self.prepare(grid=item)),Finding())
        for item in (self.plan._replace(expires=10),self.plan._replace(service=True),
                     self.plan._replace(first=self.a._replace(version=2))):
            self.assertEqual(self.take(self.prepare(plan=item)),Finding())
        self.assertEqual(self.take(Dependence(None,None,None,None)).phases,ALL)

    def test_off_path_changes(self):
        hidden = self.grid._replace(cells=(0,1)+self.values[2:])
        self.assertEqual(self.take(self.prepare(grid=hidden)),Finding(3,1,False,3))
        tied = self.grid._replace(cells=(3,)*16)
        self.assertEqual(self.take(self.prepare(grid=tied)),Finding(0,0,False,3))

    def test_all_operand_pairs_no_lookahead(self):
        for value in (self.values, tuple(i%4 for i in range(16)),
                      tuple(min(i//4,i%4) for i in range(16)), (0,1)+self.values[2:]):
            for x in range(4):
                for y in range(4):
                    entry = self.b._replace(resource=value[x*4+y])
                    want = int(any(value[i]!=value[j] and i%4==j%4 for i in range(16)
                                   for j in range(16)))
                    want += 2*int(any(len(set(value[i:i+4]))>1 for i in range(0,16,4)))
                    obs = self.prepare(grid=self.grid._replace(cells=value))
                    result = obs.take(self.a,entry,x,y,6,9,17,current=True)
                    self.assertEqual((result.global_inputs,result.phases),(want,17))
