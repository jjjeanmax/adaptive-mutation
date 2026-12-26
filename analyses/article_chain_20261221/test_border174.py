"""Only synthetic boundary and sealed-column checks. No archive required."""
from base64 import b64encode
from collections import Counter
import unittest

import border174 as b


class Timing(unittest.TestCase):
    def test_exact_endpoint(self):
        for x,y,kind in ((1,1,'same'),(1,2,'registration'),(0,1,'return'),
                         (0,2,'straddles'),(2,3,'interior'),(0,0,'interior')):
            self.assertEqual(b.relation(x,y,[1]),kind)
        with self.assertRaises(ValueError):
            b.relation(0,3,[1,2])
        with self.assertRaises(ValueError):
            b.relation(1,0,[1])

    def test_no_rounding(self):
        d = b.Decimal
        self.assertEqual(b.relation(d('1.00000000001'),d('1.2'),[d('1')]),'interior')
        self.assertEqual(b.relation(d('1'),d('1'),[d('1.00000000001')]),'interior')

    def test_unchanged_boundary_label_and_other_actor(self):
        times = [(0,1),(3,2),(7,3)]
        data = dict(truth=[dict(time_s=t,state=q) for t,q in times],observation_end_s=24,
                    clients=[],events=[],episodes=[dict(started_s=0,ended_s=8)])
        for i,(start,end,role) in enumerate(((3,3,'agent'),(5,7,'agent'),(7,7,'agent'),
                                            (3,3,'legit'),(0,0,'agent'))):
            data['clients'].append(dict(actual_response_binding=dict(request_id=i),
                                        time_s=end,actor=role))
            data['events'].append(dict(request_id=i,source='http',target='local',received_s=start))
        result = list(b.records(data))
        self.assertEqual([x[:2] for x in result],[(2,1),(2,2),(3,2),(0,0),(1,1)])
        self.assertEqual(result[0][3:5],('same',False))
        self.assertEqual(result[1][3],'return')
        self.assertEqual(result[4][3:5],('interior',True))

    def test_same_mask_is_not_recovery(self):
        count = Counter()
        for v in (1,3,4,12,63):
            b.account(count,2,v,v,False)
        self.assertEqual((count['total'],count['excluded'],count['wrong_single'],
                          count['unknown'],count['gain']),(5,2,1,2,0))
        b.account(count,2,4,63,True)
        self.assertEqual((count['gain'],count['missing']),(1,1))

    @staticmethod
    def seal(rows):
        raw = b.json.dumps(rows,separators=(',',':')).encode('ascii')
        return [0,[len(rows),b.sha256(raw).hexdigest()],b64encode(b.zlib.compress(raw))]

    def test_reject_edited_columns(self):
        stamp = self.seal([[4,4,4]])
        self.assertEqual(b.recover(stamp),(0,[[4,4,4]]))
        stamp[1][0]=2
        with self.assertRaises(ValueError):
            b.recover(stamp)
        with self.assertRaises(ValueError):
            b.recover(self.seal([[4,64,4]]))

    def test_reject_change_outside_missing(self):
        def doc(row):
            return {'entries':{'r08b/0':[0,{'clean':self.seal([row])}]}}
        a = doc([4,4,4])
        self.assertEqual(b.masks([a,a,a],0,'clean'),([[4,4,4]],(False,)))
        with self.assertRaises(ValueError):
            b.masks([a,a,doc([4,4,63])],0,'clean')


if __name__=='__main__':
    unittest.main()
