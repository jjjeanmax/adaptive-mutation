import unittest
from phase_request_zone import (
    Entry, Edge, Other, Operation, Zone, qualify, ALL, LIMIT, CROSS)


class ZoneTest(unittest.TestCase):
    def setUp(self):
        self.w = Operation('sid','task',1,'op')
        self.e = Edge('r','a','b','link')
        self.left = Entry(self.w,'origin',2,self.e)
        self.right = Entry(self.w,'target',3,self.e)
        self.zones = Entry(self.w,'zones',4,(Zone('a','1',False),Zone('b','2',False)))
        self.events = self.left,self.right,self.zones

    def assess(self,mask=16,cut=5,rows=None):
        return qualify(mask,self.w,1,cut,self.events if rows is None else rows,complete=True)

    def test_incomplete(self):
        for x in range(1,64):
            self.assertEqual(qualify(x).phases, x|1 if x&16 else x)
        self.assertEqual(qualify(False).phases,ALL)
        self.assertEqual(self.assess(cut=4).status,'missing')
        self.assertEqual(self.assess(cut=4).phases,17)
        self.assertEqual(self.assess(cut=LIMIT+1).phases,ALL)

    def test_channel(self):
        self.assertEqual(self.assess().mechanism,'across')
        self.assertEqual(self.assess().phases,17)
        self.assertEqual(self.assess(mask=ALL).phases,17)
        self.assertEqual(self.assess(mask=2).phases,ALL)
        self.assertEqual(self.assess(rows=self.events+(self.left._replace(arrived=5),)),self.assess())

    def test_other_is_not_conflict_with_abstention(self):
        f = Other('r','a','b','access')
        rows = (self.left._replace(payload=f),self.right._replace(payload=f),self.zones)
        self.assertEqual(self.assess(mask=ALL,rows=rows).status,'observed')
        self.assertEqual(self.assess(mask=CROSS,rows=rows).status,'conflict')

    def test_conflict(self):
        for x in (self.right._replace(work=self.w._replace(version=2)),
                  self.right._replace(payload=self.e._replace(request='another')),
                  self.right._replace(payload=self.e._replace(target='third')),
                  self.right._replace(arrived=0),self.left):
            self.assertEqual(self.assess(rows=(self.left,x,self.zones)).phases,ALL)
        for zones in ((Zone('a','1',False),Zone('b','1',False)),
                      (Zone('a','1',True),Zone('b','2',False)),
                      (Zone('a','1',True),Zone('b','1',False)),
                      (Zone('a','1',False),Zone('a','1',False))):
            a = self.assess(rows=(self.left,self.right,self.zones._replace(payload=zones)))
            self.assertEqual(a.phases,ALL)
            self.assertNotEqual(a.mechanism,'across')
