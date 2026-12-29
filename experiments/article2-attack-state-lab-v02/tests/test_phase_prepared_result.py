import unittest

import phase_prepared_result as m


class TestPreparedResult(unittest.TestCase):
    def setUp(self):
        self.p = m.Program(m.Scope(1,2,3,4,5,6),m.COST,tuple('xyz'),('*','y','z'))
        self.ready = m.prepare(self.p,1,1_000_000_000)

    def test_exact_and_probe_collision(self):
        for expr,kind in [(self.p.reduction,1),('x',8),('y',32)]:
            p = self.p._replace(reduction=expr)
            r = m.prepare(p,1,10)
            self.assertEqual((kind,32 if kind==32 else 63,kind,kind),
                             m.current(r,p._replace(),2,3))

    def test_cancel_across_services(self):
        p = self.p._replace(transforms=(('+',self.p.reduction,'x'),'x','z'),
                            reduction=('-','x','y'))
        self.assertEqual((63,63,1,1),m.prepare(p,1,10).predictions)

    def test_distributivity_and_order(self):
        zero = ('-',('*','z',('+','x','y')),('+',('*','x','z'),('*','z','y')))
        for result,kind in [('x',8),('y',32)]:
            p = self.p._replace(reduction=('+',result,zero))
            self.assertEqual(kind,m.prepare(p,1,10).predictions[2])

    def test_unsupported_outputs(self):
        for expr in ['x','y',('+','x','x'),('-','x','x'),('*','x','x'),
                     ('-','y','x'),('-','x','y')]:
            p = self.p._replace(reduction=expr)
            self.assertEqual({'x':8,'y':32}.get(expr,63),m.prepare(p,1,10).predictions[2])

    def test_probe_alias_is_not_a_proof(self):
        # x - yz vanishes at both probes.
        p = self.p._replace(reduction=('+','y',('-','x',self.p.reduction)))
        self.assertEqual((63,32,63,63),m.prepare(p,1,10).predictions)

    def test_separating_probe_assumes_known_family(self):
        # x + y - z vanishes at (2,3,5), but is not the zero polynomial.
        p = self.p._replace(reduction=('+','y',('-',('+','x','y'),'z')))
        self.assertEqual((63,63,63,32),m.prepare(p,1,10).predictions)

    def test_unsupported_inputs(self):
        deep = 'x'
        for _ in range(8):
            deep = ('+',deep,'y')
        for expr in (['+','x','x'],None,True,0.5,'xy','',('/','x','y'),deep,
                     ('*','x',self.p.reduction)):
            p = self.p._replace(reduction=expr)
            self.assertIsNone(m.prepare(p,1,10))
            self.assertEqual(m.UNKNOWN,m.current(self.ready,p,2,3))
        p = self.p._replace(transforms=('x',self.p.reduction,'z'))
        self.assertIsNone(m.prepare(p,1,10))

    def test_truncated_records(self):
        for p in (tuple.__new__(m.Program,()),self.p._replace(scope=tuple.__new__(m.Scope,(1,2)))):
            self.assertIsNone(m.prepare(p,1,10))
            self.assertEqual(m.UNKNOWN,m.current(self.ready,p,2,3))
        self.assertEqual(m.UNKNOWN,m.current(tuple.__new__(m.Ready,()),self.p,2,3))

    def test_registration(self):
        for a,b in [(3,3),(4,2),(True,2),(0,1),(3,None)]:
            self.assertIsNone(m.prepare(self.p,a,b))
        for p in (self.p._replace(order=True),self.p._replace(transforms=['x','y','z']),
                  self.p._replace(scope=self.p.scope._replace(revision=6.0))):
            self.assertIsNone(m.prepare(p,1,10))

    def test_expiry_tie_and_lateness(self):
        for a,b in [(1,2),(2,1),(2,1_000_000_000),(3,3+m.BUDGET_NS),(True,2),(2.0,3)]:
            self.assertEqual(m.UNKNOWN,m.current(self.ready,self.p,a,b))
        self.assertEqual(1,m.current(self.ready,self.p,2,2+m.BUDGET_NS-1)[2])

    def test_invalid_attachment(self):
        for k in m.Scope._fields:
            old = self.p.scope
            scope = old._replace(**{k:getattr(old,k)+1})
            self.assertEqual(m.UNKNOWN,m.current(self.ready,self.p._replace(scope=scope),2,3))
        for p in [self.p._replace(order=8),self.p._replace(transforms=tuple('xzy')),
                  self.p._replace(reduction=('*','z','y'))]:
            self.assertEqual(m.UNKNOWN,m.current(self.ready,p,2,3))
        self.assertEqual(m.UNKNOWN,m.current(None,self.p,2,3))

    def test_role_is_conditional(self):
        for k in (8,32):
            self.assertEqual(1,m.conditional(k,k))
            self.assertEqual(k,m.conditional(1,k))
            self.assertEqual(1|k,m.cautious(k))
            self.assertTrue(m.restrict_by_kind(1,k))
        for k in (True,8.,None,2,63):
            self.assertEqual(63,m.conditional(1,k))
            self.assertEqual(63,m.cautious(k))
            self.assertFalse(m.restrict_by_kind(1,k))
        self.assertEqual(63,m.conditional(8,1))
