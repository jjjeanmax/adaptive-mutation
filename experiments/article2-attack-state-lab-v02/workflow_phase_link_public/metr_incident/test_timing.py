import unittest

from .timing import counts, millis, position, prior_write


class Timing(unittest.TestCase):
    def test_strict_order_excludes_ties(self):
        for write, status in ((77,'earlier'),(78,'overlap'),(82,'no_earlier_mark'),(None,'no_earlier_mark')):
            self.assertEqual(prior_write(80,write,1),status)
        self.assertEqual(prior_write(80,80,0),'no_earlier_mark')

    def test_both_endpoints_can_move(self):
        for t, name in [(7,'before'),(8,'boundary'),(11,'boundary'),(12,'inside'),
                        (17,'inside'),(18,'boundary'),(21,'boundary'),(22,'after')]:
            self.assertEqual(position(t,10,20,1), name)
        self.assertEqual(position(10,10,20,0),'inside')
        self.assertEqual(position(20,10,20,0),'after')
        self.assertEqual(position(8,None,None,0),'unmarked')
        self.assertEqual(position(None,1,2,1),'absent')
        with self.assertRaises(ValueError):
            position(1,1,1,0)

    def test_totals_and_exact_offsets(self):
        self.assertEqual(millis(472091.509),472091509)
        with self.assertRaises(ValueError):
            millis(0.0001)
        result = counts([(8,11,10,12),(1,None,None,None)],0)
        self.assertEqual(result['pairs'],{'before/inside':1,'unmarked/absent':1})
        self.assertEqual(sum(result['prior_at_read'].values()),2)
