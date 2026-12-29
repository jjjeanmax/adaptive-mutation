import unittest

from phase_release_scope import (PAIR_SUMS, Binding, Part, Permit, Result, infer,
                                 protect_routine)


class TestReleaseScope(unittest.TestCase):
    def setUp(self):
        self.b = Binding(1,2,3,4,5)
        self.other = self.b._replace(task=1)
        self.auth = Permit(self.b, False)
        self.a = Part(self.b, 0, PAIR_SUMS)
        self.d = Part(self.b, 1, tuple(tuple((-1)**i*x for i,x in enumerate(r)) for r in PAIR_SUMS))
        self.parts = (self.a,self.d)

    def send(self, parts=None, auth=None, current=None, complete=True):
        return infer(self.b,self.parts if parts is None else parts,
                     self.auth if auth is None else auth,
                     current=self.b if current is None else current,complete=complete)

    def test_two_partial_outputs(self):
        self.assertEqual(self.send(),Result('complete','outside',8,4))

    def test_backup(self):
        self.assertEqual(self.send(auth=Permit(self.b,True)),Result('complete','within',8,4))

    def test_repeated_summary(self):
        self.assertEqual(self.send((self.a,Part(self.b,1,PAIR_SUMS[::-1]))),
                         Result('summary','within',4,0))

    def test_partial_excess(self):
        self.assertEqual(self.send((self.a,Part(self.b,1,(self.d.rows[0],)*4))),
                         Result('unknown','outside',5,1))

    def test_incomplete(self):
        for parts in ((),self.parts[1:],(self.a,self.a),self.parts[::-1],self.parts*2):
            self.assertEqual(self.send(parts),Result())
        for flag in (1,False,None):
            self.assertEqual(self.send(complete=flag),Result())

    def test_changed_task_and_fields(self):
        for k in Binding._fields:
            other = self.b._replace(**{k:33})
            self.assertEqual(self.send(current=other),Result())
            self.assertEqual(self.send((self.a,self.d._replace(binding=other))),Result())
            self.assertEqual(self.send(auth=Permit(other,True)),Result())

    def test_lookalikes(self):
        self.assertEqual(self.send(current=self.b._replace(session=True)),Result())
        self.assertEqual(self.send((self.a,self.d._replace(index=True))),Result())
        self.assertEqual(self.send(auth=Permit(self.b,1)),Result())
        self.assertEqual(self.send(auth=tuple(self.auth)),Result())
        self.assertEqual(self.send(current=tuple(self.b)),Result())

    def test_bad_matrix(self):
        for wrong in (True, 1.0, 65536, -65536, None):
            rows = ((wrong,)*8,)*4
            self.assertEqual(self.send((self.a,Part(self.b,1,rows))),Result())
        for rows in (PAIR_SUMS*2,list(PAIR_SUMS),((0,)*7,)*4):
            self.assertEqual(self.send((self.a,Part(self.b,1,rows))),Result())

    def test_dependent(self):
        a,b = [x._replace(rows=((0,)*8,)*4) for x in self.parts]
        self.assertEqual(self.send((a,b)),Result('unknown','within',0,0))

    def test_pivot_order(self):
        a = Part(self.b,0,tuple(tuple(int(i==j) for j in range(8)) for i in [3,0,2,1]))
        b = Part(self.b,1,tuple(tuple(int(i==j) for j in range(8)) for i in [4,7,5,6]))
        self.assertEqual(self.send((a,b)),Result('complete','outside',8,4))

    def test_keep_unknown(self):
        for code in range(7):
            raw = 1<<code if code!=6 else 63
            self.assertEqual(protect_routine(code,self.send()),raw)
            self.assertEqual(protect_routine(code,self.send(auth=Permit(self.b,True))),raw|1)
            self.assertEqual(protect_routine(code,Result()),raw)
        self.assertRaises(ValueError,protect_routine,True,Result())
