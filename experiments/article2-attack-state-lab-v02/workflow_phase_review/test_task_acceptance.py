from copy import deepcopy
import unittest

from .task_acceptance import qualify, INDEX, RECEIPT, LOOKUP


class Acceptance(unittest.TestCase):
    def setUp(self):
        item = dict(attempt=['service', 'request'], revision=17, transfer='ticket')
        ack = dict(item, unit='one', active=True)
        self.prefix = [[1,INDEX,item],[3,RECEIPT,ack],[4,LOOKUP,deepcopy(ack)]]

    def read(self, **kw):
        return qualify(['service','request'], ['one','two'], self.prefix,
                       max_age=10, **dict({'at':8}, **kw))

    def test_strict_clock(self):
        self.assertEqual(self.read().unit,'one')
        self.assertEqual(self.read().valid_until,11)
        self.assertEqual(self.read(at=11).status,'expired')
        self.assertEqual(self.read(at=4).status,'incomplete')
        self.assertEqual(self.read(at=4,refresh=False).unit,'one')
        self.prefix[2][0]=3
        self.assertEqual(self.read().status,'unordered_read')

    def test_scope_and_revocation(self):
        for i in range(3):
            for wrong in [dict(attempt=['peer']), dict(revision=True), dict(transfer='other'),
                          dict(revision=16),dict(label='q0')]:
                saved=self.prefix[i][2]
                self.prefix[i][2]=dict(saved,**wrong)
                self.assertIsNone(self.read().unit)
                self.prefix[i][2]=saved
        self.prefix[2][2]['active']=False
        self.assertEqual(self.read().status,'inactive')
        self.assertEqual(self.read(refresh=False).unit,'one')

    def test_conflict_after_cut(self):
        self.prefix.append([8,LOOKUP,dict(self.prefix[-1][2],unit='two')])
        self.assertEqual(self.read().unit,'one')
        self.assertEqual(self.read(at=9).status,'duplicate')
        self.prefix.pop(2)
        self.assertEqual(self.read(at=9).status,'different_unit')

    def test_requires_distinct_receipt_and_index(self):
        for i in range(3):
            row=self.prefix.pop(i)
            self.assertIsNone(self.read().unit)
            self.prefix.insert(i,row)
        self.prefix[0][0]=False
        self.assertIsNone(self.read().unit)
        self.assertIsNone(qualify([],[],[],at=10,max_age=2).unit)
