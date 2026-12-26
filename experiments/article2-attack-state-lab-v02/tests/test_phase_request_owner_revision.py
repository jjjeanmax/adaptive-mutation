import unittest

from phase_request_owner_revision import Grant, select, Work, Receipt, ALL, LIMIT


class OwnerChecks(unittest.TestCase):
    def setUp(self):
        self.work = Work('session','task',2,'request',7,9)
        self.start = Grant(self.work,'target',3,True)
        self.r = Receipt(self.work,10,20,4)

    def test_exact_snapshot(self):
        self.assertEqual(select(self.work,10,self.r,self.start,self.start,30,trusted=True),
                         (True,4,'current'))
        for target in ('alternate','target'):
            for generation in (1,2,4,5):
                row = Grant(self.work,target,generation,True)
                status = select(self.work,10,self.r,self.start,row,30,trusted=True)
                self.assertFalse(status.current)
                self.assertEqual(status.phases,ALL)

    def test_invalid_or_expired(self):
        for row in (None,self.start._replace(generation=True),self.start._replace(present=1),
                    self.start._replace(target=''),self.start._replace(present=False)):
            self.assertFalse(select(self.work,10,self.r,self.start,row,30,trusted=True).current)
        for t in (True,19,20,LIMIT+10):
            self.assertFalse(select(self.work,10,self.r,self.start,self.start,t,trusted=True).current)
        self.assertFalse(select(self.work,10,self.r,self.start,self.start,30).current)
        self.assertFalse(select(self.work,10,self.r._replace(phases=0),self.start,
                                self.start,30,trusted=True).current)

    def test_every_identity_field(self):
        for key,value in zip(Work._fields,('s','t',3,'req',8,3),strict=True):
            other = self.work._replace(**{key:value})
            self.assertFalse(select(self.work,10,self.r,self.start,self.start._replace(work=other),
                                    30,trusted=True).current)
            self.assertFalse(select(self.work,10,self.r._replace(work=other),self.start,self.start,
                                    30,trusted=True).current)
            self.assertFalse(select(self.work,10,self.r,self.start._replace(work=other),self.start,
                                    30,trusted=True).current)
