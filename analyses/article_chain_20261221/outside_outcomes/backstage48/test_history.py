import json
import unittest

import link_history as h


class MaskedLinks(unittest.TestCase):
    def test_equal_times_do_not_inform_each_other(self):
        pair = [dict(events=[1,2],matches=[]),dict(events=[1,3],matches=[1])]
        result = h.evaluate([pair],[[[[4],[4]],[[4],[4]]]],(0,))
        self.assertEqual((result['first'],result['mixed'],result['marked_mixed']),(2,2,1))

    def test_an_earlier_match_can_belong_to_the_other_job(self):
        pair = [dict(events=[1],matches=[]),dict(events=[2,3,4],matches=[0])]
        result = h.evaluate([pair],[[[[4]],[[4],[4],[None]]]],(0,))
        self.assertEqual([result[k] for k in ('first','marked_wrong','mixed','missing')],[1,1,1,1])

    def test_missing_and_run_boundary(self):
        pair = [dict(events=[1,2],matches=[]),dict(events=[4],matches=[])]
        features = [[[4],[None]],[[4]]]
        result = h.evaluate([pair,pair],[features,features],(0,))
        self.assertEqual([result[k] for k in ('rows','first','wrong','missing')],[6,2,2,2])

    def test_fixed_bridge(self):
        snapshot = h.read()
        features = json.loads(h.PATH.read_bytes())
        self.assertEqual(h.verify.digest(features),
                         'ebc11a2859925cd460643daf9ed8d4a226301771e7c3c79e549b72faa3f69cfb')
        for add,n,m in ((False,110,39),(True,200,32)):
            result = h.report(snapshot,features,add)
            for cell in result.values():
                self.assertEqual(sum(cell.get(k,0) for k in ('correct','wrong','first','mixed','missing')),712)
            triplet=result['step+process+pid']
            self.assertEqual([triplet[k] for k in ('correct','wrong','marked_correct','marked_mixed')],
                             [n,m,12,7])
