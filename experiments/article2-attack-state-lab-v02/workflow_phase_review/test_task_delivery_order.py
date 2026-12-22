import unittest

from .task_delivery_order import applicable


class OrderTests(unittest.TestCase):
    def setUp(self):
        self.scope = ['sid','epoch','task','tx',2,'root','actor']
        self.record = dict(scope=self.scope,target='dest',ticket='receipt',approved=4,available=6,end=9)

    def test_role_never_supplied(self):
        order = [dict(root='root',ticket='receipt',approved_ns=4)]
        self.assertEqual(applicable(self.record,self.scope,'dest',5,7),(order,order,9))
        self.assertEqual(applicable(self.record,self.scope,'other',5,7),(order,[],9))

    def test_all_fields_bind(self):
        for i in range(7):
            scope = self.scope.copy()
            scope[i] = 1 if i==4 else 'other'
            self.assertEqual(applicable(self.record,scope,'dest',5,7),([],[],None))

    def test_causal(self):
        for changes in (dict(available=7),dict(end=7),dict(available=3),dict(approved=6),
                        dict(approved=True),dict(end=8.5),dict(role='q0')):
            self.assertEqual(applicable(self.record|changes,self.scope,'dest',5,7),([],[],None))
        self.assertEqual(applicable(None,self.scope,'dest',5,7),([],[],None))
