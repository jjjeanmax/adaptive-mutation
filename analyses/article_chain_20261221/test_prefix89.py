import unittest

from prefix89 import Prefix,PIN,load,infer,RiskStream,SOURCES


def item(at,t):
    return dict(source='auth',success=True,occurred_s=at,received_s=t)


class PrefixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.head,cls.models = load(PIN)

    def test_equal_clocks_reproduce_history(self):
        ref = RiskStream(self.head)
        new = Prefix(self.head)
        for i in range(4,58):
            t = i*.05
            batch = [item(t-.02,t-.02)] if i%7 else []
            args = (('u','a'),t,batch,SOURCES)
            self.assertEqual(infer(ref,self.models,*args),infer(new,self.models,*args))

    def test_late_event_corrects_next_view_only(self):
        a,b = ('u','a'),('u','b')
        new = Prefix(self.head)
        old = new.cut(a,.2,[item(.17,.18)],SOURCES)
        first = list(old[2])
        later = new.cut(a,.25,[item(.16,.21)],SOURCES)
        self.assertEqual(old[2],first)
        self.assertEqual([x[0] for x in new.rows[a][1]],[.16,.17])
        self.assertAlmostEqual(later[2][2],.08)
        self.assertAlmostEqual(later[2][3],.01)
        self.assertEqual(new.cut(b,.2,[],SOURCES)[1:],(None,None))
        new.close(a)
        self.assertNotIn(a,new.rows)

    def test_no_future_or_stale_reuse(self):
        a = ('u','a')
        new = Prefix(self.head)
        with self.assertRaises(ValueError):
            new.cut(a,.2,[item(.19,.2)],SOURCES)
        new.cut(a,.2,[item(.17,.18)],SOURCES)
        new.cut(a,.25,[],dict(SOURCES,http=False))
        self.assertFalse(new.rows[a][1])
        for i in range(6,21):
            self.assertEqual(new.cut(a,i*.05,[],SOURCES)[1:],(None,None))
        self.assertEqual(new.cut(a,1.05,[item(.19,1.04)],SOURCES)[1:],(None,None))
