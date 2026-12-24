import unittest

from phase_gaps import ALL, GapModel
from phase_support import Support, SupportStream, predict, summarize
from phase_replay.support_fit import SOURCES, label, weights


def fake(width=374, q=1):
    return GapModel(dict(columns=width,temperature=1.,threshold=.60,base=[0.]*6,
                         trees=[[[-1,0.,0,0,float(j==q)*3.]] for j in range(480)]))


def words():
    pairs=[[[45],[3,0,0,0,0,0]],[[46],[0,2,2,2,2,2]]]
    return dict(full=pairs,residual=pairs)


def event(t,**extra):
    return dict(occurred_s=t,received_s=t,source='auth',success=True,**extra)


class SupportTests(unittest.TestCase):
    def setUp(self):
        self.state=SupportStream([],dict(control=fake(),robust=fake()),words())
        self.key=('s','x')

    def test_strict_transition_weight(self):
        t=[0.,.2,.7]
        q=[0,2,1]
        self.assertEqual(label(t,q,.2),(0,False))
        self.assertEqual(label(t,q,.4),(2,True))
        self.assertEqual(label(t,q,.40001),(2,False))
        self.assertEqual(label(t,q,.70001),(1,True))
        a=weights([True,False,True,False],4.)
        self.assertAlmostEqual(a.sum(),476*36)
        self.assertEqual(a[0],4*a[1])

    def test_vocabulary_requires_all_classes_and_distinct_words(self):
        with self.assertRaises(ValueError):
            Support(dict(words(),full=words()['full'][:1]))
        with self.assertRaises(ValueError):
            Support(dict(words(),full=words()['full']*2))

    def test_relative_age_requires_three_intervals(self):
        series=[(i*.05,1.) for i in range(4)]
        self.assertEqual(summarize(series[:3],.2)[4:6],[-1.,-1.])
        self.assertEqual(summarize(series,.2)[4:6],[50,1.])

    def test_support_features_ignore_metadata(self):
        a,b,c=self.state.cut(self.key,.2,[event(.18)],SOURCES)
        d,e,f=self.state.cut(('s','y'),.2,[event(.18,phase=5,task='arbitrary')],SOURCES)
        self.assertEqual((a,b,c),(d,e,f))
        self.assertEqual((len(b),len(c)),(578,702))
        self.assertEqual(c[:578],b)
        self.assertEqual(c[580:584],[1,1,1,20])
        self.assertEqual(c[590],0)

    def test_no_inheritance_and_no_future(self):
        self.state.cut(self.key,.2,[event(.18)],SOURCES)
        self.assertEqual(self.state.cut(('s','y'),.2,[],SOURCES),('empty_window',None,None))
        with self.assertRaises(ValueError):
            self.state.cut(self.key,.25,[event(.25)],SOURCES)
        self.state.close(self.key)
        self.assertEqual(self.state.cut(self.key,.2,[],SOURCES),('empty_window',None,None))

    def test_missing_source_and_recovery(self):
        heads=dict(transition=fake(578,1),support=fake(702,3),weighted=fake(702,4))
        answers=predict(self.state,heads,self.key,.2,[event(.18)],SOURCES)
        self.assertEqual([a.possible for a in answers],[(1,),(3,),(4,)])
        for end,sources in ((.25,dict(SOURCES,flow=False)),(.3,SOURCES)):
            answers=predict(self.state,heads,self.key,end,[event(end-.01)],sources)
            self.assertTrue(all(a.possible==ALL and not a.probabilities for a in answers))


if __name__=='__main__':
    unittest.main()
