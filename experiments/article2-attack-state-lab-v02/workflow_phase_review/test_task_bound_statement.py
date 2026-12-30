import unittest
from contextvars import copy_context
from threading import Thread

from .task_bound_statement import Accepted, ActiveCommand, Evidence, PHASES


class TestBoundCommand(unittest.TestCase):
    def setUp(self):
        self.a, self.b = self.catalog = (object(), object())
        self.one = Accepted('q', 1)
        self.ticket = Evidence(self.one, 'job', None)
        self.case = Evidence(self.one, None, 'link')
        self.reg = ActiveCommand('q', lambda c: (c is self.a, int(c is self.a)))

    def test_closed_scope(self):
        reg = self.reg
        self.assertEqual(reg.observe(self.a, self.ticket), (PHASES,)*3)
        with reg.dispatch(self.one, self.a, self.catalog):
            self.assertEqual(reg.observe(self.a,self.ticket)[2], ('q0',))
            self.assertEqual(reg.observe(self.a,self.case)[2], ('q3',))
            self.assertEqual(reg.observe(self.b,self.case), (PHASES,)*3)
            ctx = copy_context()
        self.assertEqual(ctx.run(reg.observe, self.a, self.ticket), (PHASES,)*3)
        with self.assertRaises(ValueError), reg.dispatch(self.one, self.a, self.catalog):
            self.fail()

    def test_reuse(self):
        reg = self.reg
        with reg.dispatch(self.one,self.b,self.catalog):
            self.assertEqual(reg.observe(self.b,self.case)[2], ('q5',))
            prior = copy_context()
        two = Accepted('q', 2)
        with reg.dispatch(two,self.b,self.catalog):
            self.assertEqual(prior.run(reg.observe,self.b,self.case), (PHASES,)*3)
            for e in (self.case, self.ticket, None, Evidence(two,None,None),
                      Evidence(two,'job','link'), Evidence(two,None,' '),
                      Evidence(Accepted('q', 2),None,'other')):
                self.assertEqual(reg.observe(self.b,e)[2], ('q0','q5'))
            self.assertEqual(reg.observe(self.b,Evidence(two,'new',None))[2], ('q0',))

    def test_revocation_and_error(self):
        reg = self.reg
        with self.assertRaises(LookupError), reg.dispatch(self.one,self.a,self.catalog):
            reg.withdraw()
            self.assertEqual(reg.observe(self.a, self.ticket), (PHASES,)*3)
            raise LookupError()
        self.assertEqual(reg.observe(self.a,self.ticket), (PHASES,)*3)

    def test_unknown_handle_and_owner(self):
        for command, item in ((object(),self.one),(self.a,Accepted('other',4)),
                              (self.a,Accepted('q',True))):
            with self.assertRaises(ValueError), self.reg.dispatch(item,command,self.catalog):
                self.fail()
        with self.reg.dispatch(self.one,self.a,self.catalog):
            ctx = copy_context()
            seen = []
            t = Thread(target=lambda: seen.append(ctx.run(self.reg.observe,self.a,self.ticket)))
            t.start()
            t.join()
            self.assertEqual(seen, [(PHASES,)*3])
            with self.assertRaises(ValueError), self.reg.dispatch(Accepted('q',2),self.b,self.catalog):
                self.fail()

    def test_invalid_or_retired(self):
        for shape in ((False,1),(True,0),(1,1),(False,False),None):
            reg = ActiveCommand('q', lambda _: shape)
            with reg.dispatch(self.one,self.a,self.catalog):
                self.assertEqual(reg.observe(self.a,self.ticket), (PHASES,)*3)
        reg = ActiveCommand('q', lambda _: (reg.withdraw() or True, 1))
        with reg.dispatch(self.one,self.a,self.catalog):
            self.assertEqual(reg.observe(self.a,self.ticket), (PHASES,)*3)
