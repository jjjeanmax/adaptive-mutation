"""Only numerical records; tests launch no processes."""
from unittest import TestCase
import audit292u as a
import capture292u as c


class Records(TestCase):
    def setUp(self):
        self.req=[5,0,1,256]
        self.sample=(5,0,1,204,120)
        self.total=sum(x*x for x in range(1,257))
        self.rows=[[1,5,8,90,self.total,0],
                   [100,110,120,165,self.total,0,0,130,135,0,140,list(self.sample)],
                   [200,210,220,280,self.total,0]]

    def test_schedule(self):
        self.assertEqual(a.design(),c.design())
        self.assertEqual(len(c.design()),256)

    def test_identity(self):
        self.assertEqual(c.classify(0,self.sample,self.req,125),0)
        self.assertEqual(c.classify(1,self.sample,self.req,125),1)

    def test_missing(self):
        self.assertEqual(c.classify(-1,self.sample,self.req,125),-1)
        self.assertEqual(c.classify(0,None,self.req,125),-1)

    def test_stale(self):
        for i in range(4):
            s=list(self.sample)
            s[i]+=1
            self.assertEqual(c.classify(0,s,self.req,125),-1)

    def test_unordered(self):
        for seen in (119,120):
            self.assertEqual(c.classify(0,self.sample,self.req,seen),-1)

    def replay(self):
        return a.one('direct',256,5,0,1,0,self.rows)[0]

    def test_fast(self):
        r=self.replay()
        self.assertEqual((r['strict'],r['timely']),(1,1))

    def test_equality(self):
        self.rows[1][10]=165
        r=self.replay()
        self.assertEqual((r['strict'],r['timely'],r['equal_finish']),(0,0,1))

    def test_bad_result(self):
        self.rows[1][4]+=1
        self.assertRaises(ValueError,self.replay)

    def test_bad_match(self):
        self.rows[1][-1][1]=1
        self.assertRaises(ValueError,self.replay)

    def test_stale_peer(self):
        self.rows[1][6]=1
        self.assertRaises(ValueError,self.replay)

    def test_control_limit(self):
        self.rows[0][3]=41
        r=self.replay()
        self.assertEqual((r['strict'],r['timely']),(0,1))
