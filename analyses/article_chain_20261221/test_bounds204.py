from unittest import TestCase
import bounds204 as m


def item(i,host=0,obj=0,who='a'):
    return (i,m.Intake(m.Query(str(i),who,obj,'GET'),host),m.Link(str(i),who))


def keys(batches,codes):
    return dict(m.observations(batches,codes))


class Bounds(TestCase):
    def test_equal_limit_is_not_a_cut(self):
        for delay in (m.LIMIT,m.LIMIT+1):
            o = keys([(1,[item(0)]),(1+delay,[item(1)])],[200,200])
            self.assertEqual(o[0]==o[1],delay>m.LIMIT)

    def test_hidden_current(self):
        def run(code):
            return keys([(1,[item(0),item(1)]),(3,[item(2)])],[code,200,200])
        a,b = run(200),run(500)
        self.assertEqual(a[0],a[1])
        self.assertEqual(a[1],b[1])
        self.assertNotEqual(a[2],b[2])

    def test_unordered_renaming(self):
        def run(s,t):
            return keys([(1,[s,t]),(2,[item(2,s[1].service if s[0]==0 else t[1].service)])],
                        [200,200,200])[2]
        self.assertEqual(run(item(0,8),item(1,9)),run(item(1,3),item(0,2)))

    def test_rotation(self):
        first = (0,item(0)[1],m.Link('0','b'))
        o = keys([(1,[first]),(2,[item(1,who='b')])],[200,200])
        self.assertTrue(o[1][0][0][0][0][3])
        self.assertNotEqual(o[1],o[0])

    def test_projection(self):
        def run(obj):
            return keys([(1,[item(0)]),(2,[item(1,obj=obj)])],[200,200])[1]
        a,b = run(0),run(2)
        self.assertNotEqual(a[0],b[0])
        self.assertEqual(a[1],b[1])

    def test_joint(self):
        base = [(236,26,0,0,0),(2,20,0,0,18),(4099,0,0,0,0),(0,714,0,0,10)]
        self.assertTrue(m.assess(base)['joint_with_first'])
        control = [(236,26,256,0,0),(2,20,192,0,18),*base[2:],(0,0,64,0,0)]
        result = m.assess(control)
        self.assertFalse(result['joint'])
        self.assertEqual(result['targets'],[3470,608,410,0,23])
        self.assertEqual(result['limits'],[216,38,25,0,1])
        self.assertEqual(result['maxima']['archive_first_safe']['first'],10)
        self.assertEqual(result['maxima']['archive_first_safe']['control201'],320)

    def test_exact_error_budget(self):
        group = [(1,8,1,1,8),(19,0,19,19,0),(0,2,0,0,0)]
        self.assertTrue(m.assess(group)['joint_with_first'])
        bad = [group[0],(19,0,19,18,0),group[2]]
        self.assertFalse(m.assess(bad)['joint'])
