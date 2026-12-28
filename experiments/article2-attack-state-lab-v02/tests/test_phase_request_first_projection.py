import unittest

from phase_request_first_projection import FirstRead,ALL,CATALOG,DEPTH,GAP


class SingleRead(unittest.TestCase):
    def setUp(self):
        self.epoch = object()
        self.table = bytes(range(1,DEPTH+1))
        self.obs = FirstRead(self.table,self.epoch)

    def test_limit(self):
        for i in range(DEPTH-1):
            self.obs.closed(self.epoch,2*i,2*i+1,409)
        self.obs.closed(self.epoch,100,101,200)
        self.assertEqual(self.obs.first(self.epoch,102,CATALOG),DEPTH)

    def test_once(self):
        self.obs.closed(self.epoch,0,0,200)
        self.assertEqual(self.obs.first(self.epoch,GAP,CATALOG),1)
        self.assertEqual(self.obs.first(self.epoch,GAP,CATALOG),ALL)

    def test_invalid_completion_or_expiry(self):
        for t in (0,10,9,GAP+1,None,False):
            reader = FirstRead(self.table,self.epoch)
            reader.closed(self.epoch,0,10,200)
            self.assertEqual(reader.first(self.epoch,t,CATALOG),ALL)

    def test_unknown_handler(self):
        self.obs.closed(self.epoch,0,0,200)
        self.assertEqual(self.obs.first(self.epoch,10,0),ALL)
        self.assertEqual(self.obs.first(self.epoch,11,CATALOG),ALL)

    def test_lost_open(self):
        self.obs.closed(self.epoch,0,0,409)
        self.assertEqual(self.obs.first(self.epoch,10,CATALOG),ALL)

    def test_overflow(self):
        for i in range(DEPTH):
            self.obs.closed(self.epoch,i,i,409)
        self.obs.closed(self.epoch,100,101,200)
        self.assertEqual(self.obs.first(self.epoch,102,CATALOG),ALL)

    def test_retirement(self):
        self.obs.closed(self.epoch,0,0,200)
        self.obs.revoke()
        self.assertEqual(self.obs.first(self.epoch,1,CATALOG),ALL)

    def test_bad_chain(self):
        for date,end,status in ((1,1,409),(3,2,409),(GAP+1,GAP+1,409),
                                (2,2,None),(2,2,401),(2,2,200)):
            reader = FirstRead(self.table,self.epoch)
            reader.closed(self.epoch,0,1,409)
            reader.closed(self.epoch,date,end,status)
            reader.closed(self.epoch,GAP+2,GAP+2,200)
            self.assertEqual(reader.first(self.epoch,GAP+3,CATALOG),ALL)

    def test_wrong_version(self):
        self.obs.closed(self.epoch,0,1,200)
        self.assertEqual(self.obs.first(object(),2,CATALOG),ALL)

    def test_wrong_source(self):
        self.obs.closed(object(),0,1,409)
        self.obs.closed(self.epoch,2,2,200)
        self.assertEqual(self.obs.first(self.epoch,3,CATALOG),ALL)

    def test_bad_table(self):
        with self.assertRaises(ValueError):
            FirstRead(self.table[:4],self.epoch)
