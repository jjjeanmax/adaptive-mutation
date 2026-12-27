"""Passive prefix diagnostics, including regression against saved counts."""
import json
import unittest
import prefix247a as p


class Prefix(unittest.TestCase):
    def test_scoped_equality_and_status(self):
        def sample(a,b,c,code=200):
            return p.key([(('POST',p.OPEN,a,1),200),
                          (('GET',p.CATALOG,b,2),code)],
                         ('GET',p.CATALOG,c,2),True)
        self.assertEqual(sample(1,2,2),sample(99,5,5))
        self.assertNotEqual(sample(1,2,2),sample(1,2,1))
        self.assertNotEqual(sample(1,2,2),sample(1,2,2,401))

    def test_post_starts_at_last_success(self):
        step=('POST',p.OPEN,1,1)
        self.assertEqual(p.post(((step,401),)),())
        self.assertEqual(p.post(((step,401),(step,200),(step,401))),
                         ((step,200),(step,401)))

    def test_collision_and_previous_step(self):
        archive=json.loads(p.OUT.read_bytes())
        self.assertEqual(archive['pins']['prefix247a.py'],p.a.c.digest(p.HERE/'prefix247a.py'))
        for source,n,m in [('r08b',435,22),('train',1886,47)]:
            data=archive['views'][source]
            self.assertEqual(data['previous_before_open']['POST/3/401/same'],{'q3':m})
            for view in ('open','open_items'):
                cells=data['views'][view]
                self.assertEqual(cells['q3']['mixed'],1)
                self.assertEqual(cells['q3']['counts']['routine'],n)
                self.assertEqual(cells['q3']['unavoidable'],m)
                self.assertEqual(cells['q5']['mixed'],0)
                self.assertEqual([x['matching_sql'] for x in cells['sqlite']],
                                 [120]*5 if view=='open' else [120,80,40,0,0])

    def test_sql_projection(self):
        d=p.collect(p.sql())
        reference=json.loads(p.OUT.read_bytes())['views']['sqlite']
        self.assertEqual(p.summary(d,d[1]),reference)
        self.assertEqual(reference['previous_before_open'],{'GET/2/200/same':{'routine':120}})


if __name__=='__main__':
    unittest.main()
