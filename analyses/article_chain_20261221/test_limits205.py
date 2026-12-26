from unittest import TestCase
import limits205 as m


def item(i,h,who='a',after=None,method='GET'):
    field = m.Intake(m.Query(str(i),who,i,method),h)
    return i,field,m.Link(str(i),after or who)


def pair(path='/',code=200,tick=2,second=1):
    return dict(m.descriptions([(1,[item(0,0)]),(tick,[item(1,second)])],
                               [path,None],[code,200]))


class Limits(TestCase):
    def test_explicit_bit(self):
        for path in ('/','/info'):
            self.assertTrue(pair(path)[1][1][1])
        self.assertIs(pair('/other')[1][1][1],False)
        self.assertEqual(pair('/other')[1][0],pair('/info')[1][0])
        self.assertEqual(pair('/other')[0],pair('/info')[0])

    def test_ineligible(self):
        self.assertIsNone(pair(code=403)[1][1][1])
        self.assertIsNone(pair(second=0)[1][1][1])
        self.assertIsNone(pair(tick=m.LIMIT+2)[1][1][1])
        self.assertTrue(pair(tick=m.LIMIT+1)[1][1][1])
        after_rotation = [(1,[item(0,0,after='b')]),(2,[item(1,1,'b')])]
        self.assertIsNone(dict(m.descriptions(after_rotation,['/',None],[200,200]))[1][1][1])

    def test_ineligible_prior_group(self):
        data = [(1,[item(0,0),item(1,0)]),(2,[item(2,1)])]
        result = dict(m.descriptions(data,['/','/',None],[200]*3))
        self.assertTrue(all(v[2][1] is None for v in result.values()))

    def test_no_open_group_or_status_leak(self):
        data = [(1,[item(0,0)]),(2,[item(1,1),item(2,2)])]
        result = dict(m.descriptions(data,['/','/',None],[200,409,500]))
        self.assertEqual(result[1],pair()[1])
        self.assertEqual(result[2],pair()[1])

    def test_remember_prior_not_current(self):
        data = [(1,[item(0,0)]),(2,[item(1,1)]),(3,[item(2,1)])]
        result = dict(m.descriptions(data,['/',None,None],[200,200,200]))
        self.assertIsNone(result[2][1][1])
        self.assertTrue(result[2][2][1])

    def test_synthetic_exposure(self):
        rows = m.hypothetical()
        self.assertEqual(len(rows),128)
        self.assertEqual(m.partition(rows,1),[(0,0,0,0,128,0,0,0)])
        self.assertEqual(rows[0][0],pair()[1])

    def test_exact_limit_new_control(self):
        def count(n):
            return m.assess([(2,20,0,0,n,18,0,0),
                             (4335,0,512,512,128-n,0,128,128),
                             (0,740,0,0,0,10,0,0)])
        self.assertEqual(count(6)['maxima']['archive']['first_q1'],28)
        self.assertEqual(count(7)['maxima']['archive']['first_q1'],10)
        self.assertEqual(count(128)['maxima']['archive']['synthetic_second'],0)
        self.assertEqual(count(128)['limits'],[216,38,25,25,6,1,6,6])
        self.assertFalse(count(7)['joint'])

    def test_absence_of_extra_control(self):
        rows = [(2,20,0,0,0,18,0,0),(4335,0,512,512,0,0,128,128),
                (0,740,0,0,0,10,0,0)]
        result = m.assess(rows)
        self.assertTrue(result['joint'])
        self.assertEqual(result['counts']['enumerated'],3)
