"""Only numerical records; tests launch no processes."""
from unittest import TestCase
from unittest.mock import patch
import audit293u as a
import capture293u as c


class Link:
    closed=False

    def fileno(self):
        return 12


class Records(TestCase):
    def setUp(self):
        self.req=[5,0,1,256]
        self.sample=(5,0,1,204,120)
        self.total=sum(x*x for x in range(1,257))
        self.rows=[[1,5,8,90,self.total,0],
                   [100,110,120,165,self.total,0,0,130,135,0,140,list(self.sample)],
                   [200,210,220,280,self.total,0]]
        self.link=Link()

    def test_schedule(self):
        self.assertEqual(a.design(),c.design())
        self.assertEqual(list(map(len,c.design())),[160,160])
        self.assertLess(160*24,4096)
        for block in c.design():
            for n in (256,65536):
                for swap in (0,1):
                    for mode in c.MODES:
                        key=[mode,n,swap]
                        self.assertEqual(sum(r[3] for r in block if r[:3]==key),4)

    def test_binding_only_once(self):
        with patch.object(c,'client_id',return_value=9) as call:
            store=c.Binding([self.link],{9:0})
            for i in range(3):
                self.assertEqual(store.lookup(self.link),0)
            call.assert_called_once_with(self.link)

    def test_different_channel_same_handle(self):
        with patch.object(c,'client_id',return_value=9):
            store=c.Binding([self.link],{9:0})
            self.assertEqual(store.lookup(Link()),-1)
            self.link.closed=True
            self.assertEqual(store.lookup(self.link),-1)

    def test_relay(self):
        with patch.object(c,'client_id',return_value=5):
            store=c.Binding([self.link],{9:0})
            self.assertEqual(store.lookup(self.link),-1)

    def test_registration_not_an_observation(self):
        with patch.object(c,'client_id',return_value=9):
            store=c.Binding([self.link],{9:0})
        for mode,sample in [('stale',(1,0,1,204,118)),('lost',None),
                            ('direct',self.sample)]:
            with patch.object(c,'client_id',side_effect=AssertionError), patch.object(c,'snapshot',return_value=sample):
                r=c.observe(mode,{0:(self.link,self.req,100)},[None],{},store)
                self.assertEqual(r[0][3],0 if mode=='direct' else -1)

    def test_worker_change(self):
        links=[self.link,Link()]
        with patch.object(c,'client_id',side_effect=[9,12]):
            store=c.Binding(links,{9:0,12:1})
        for k in (0,1):
            with patch.object(c,'snapshot',return_value=self.sample):
                r=c.observe('direct',{0:(links[k],self.req,100)},[None,None],{},store)
                self.assertEqual(r[0][3],k)

    def test_preexisting(self):
        with patch.object(c,'client_id',return_value=9) as call, patch.object(c,'snapshot',return_value=self.sample):
            r=c.observe('direct',{0:(self.link,self.req,100)},[None],{9:0},None)
            self.assertEqual(r[0][3],0)
            call.assert_called_once_with(self.link)

    def replay(self):
        return a.one(self.rows,None,0,0,5,256,1,'direct')[0]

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

    def test_paired(self):
        for i,j,z in ((1,1,'both'),(0,0,'neither'),(1,0,'loss'),(0,1,'gain')):
            s=a.compare(*(dict.fromkeys(('timely','correct','strict'),k) for k in (i,j)))
            self.assertEqual(s['timely_'+z],1)
            self.assertEqual(len(s),3)
