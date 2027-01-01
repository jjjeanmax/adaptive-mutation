import unittest

from phase_joint_paths406 import Kernel, m
from phase_session_placement439 import Observer, Place, Registration, Waiting, choose


class Echo:
    initial = frozenset({(0,0,())})

    @staticmethod
    def predict(states,col):
        return 2 if next(iter(states))[2] else 1, states

    @staticmethod
    def normalize(col, status):
        return status

    @staticmethod
    def advance(states, col, status):
        return frozenset({(0,0,(m.OPS[col], status))})


class PlacementTest(unittest.TestCase):
    def setUp(self):
        self.channels = (object(),object())
        self.x, self.y, self.scope = object(), object(), object()
        self.s = Observer(Kernel(Echo,()),(frozenset({(0,True,0)}),),self.channels)

    def send(self,op,lane,x=None,skip=False):
        w = Waiting(self.channels[lane],self.s.step+1,object())
        n = Place(self.s.step+1,self.scope,self.channels[lane],w)
        return self.s.issue('GET' if op in 'GC' else 'POST',op,x,self.scope,w,n,skip)

    def both(self):
        for lane,session in enumerate((self.x,self.y)):
            self.send('O',lane)
            self.s.returned(lane,200,session,self.scope,True)

    def test_registration(self):
        r = Registration(self.channels)
        self.y = Waiting(self.channels[0],1,self.y)
        n = Place(1,self.x,self.channels[0],self.y)
        self.assertEqual(r.lookup(1,self.x,self.y,n),0)
        with self.assertRaises(ValueError):
            r.lookup(1,self.x,self.y,n)
        self.assertIsNone(r.lookup(2,self.x,self.y,n))

    def test_identity(self):
        a,b = [],[]
        for alt in (dict(session=b), dict(channel=[]), dict(channel=b),
                    dict(delivery=object()),dict(generation=True)):
            w = Waiting(a,1,object())
            n = Place(1,a,a,w)._replace(**alt)
            self.assertIsNone(Registration((a,b)).lookup(1,a,w,n))

    def test_missing_notice_consumes_delivery(self):
        r = Registration(self.channels)
        w = Waiting(self.channels[1],1,self.y)
        self.assertIsNone(r.lookup(1,self.x,w,None))
        w.generation = 2
        n = Place(2,self.x,self.channels[1],w)
        self.assertIsNone(r.lookup(2,self.x,w,n))

    def test_two_distinct_lines(self):
        for channels in ((None,None),(self.x,self.x),(self.x,),[self.x,self.y]):
            with self.assertRaises(ValueError):
                Registration(channels)

    def test_preserve_existing(self):
        self.assertEqual(choose((8,0),1),(8,0))
        self.assertEqual(choose((0,3),0),(0,3))
        self.assertEqual(choose((4,5),None),(4,5))
        self.assertEqual(choose((4,5),0),(4,0))
        self.assertEqual(choose((4,5),1),(0,5))

    def test_moved_session(self):
        self.both()
        for base,personal,old,actual,gap,control in self.send('C',0,self.x,True):
            self.assertTrue(all(base))
            self.assertEqual(personal,(base[0],0))
            self.assertEqual(old,(0,base[1]))
            self.assertEqual(actual,control)
            self.assertEqual(personal,actual)
            self.assertEqual(gap,base)
        self.s.returned(0,200,None,self.scope,False)
        self.assertEqual(self.s.prev,0)

    def test_reset(self):
        self.both()
        self.send('G',0)
        self.s.returned(0,200,None,self.scope,False)
        self.assertIsNone(self.s.held[0])
        self.assertIs(self.s.held[1],self.y)
        for base,p,o,a,g,_ in self.send('C',0):
            self.assertEqual((base,)*4,(p,o,a,g))

    def test_failed_open(self):
        self.both()
        self.send('O',0)
        self.s.returned(0,401,None,self.scope,True)
        self.assertIsNone(self.s.held[0])
        self.assertIs(self.s.common,self.scope)

    def test_reply_order(self):
        with self.assertRaises(ValueError):
            self.s.returned(0,200,None,None,False)
        self.send('O',1)
        with self.assertRaises(ValueError):
            self.send('C',0)
        with self.assertRaises(ValueError):
            self.s.returned(1,200,None,self.scope,False)

    def test_no_guess_updates_before_return(self):
        self.both()
        self.send('C',0,self.x)
        self.assertEqual(self.s.prev,1)
        self.s.returned(1,200,None,self.scope,True)
        self.assertEqual(self.s.prev,1)
        self.assertNotEqual(self.s.streams[0].profiles[1].past,self.s.streams[1].profiles[1].past)
