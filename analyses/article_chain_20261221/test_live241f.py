import unittest

import live241f as x
import score241f as s


class Gate(unittest.TestCase):
    def test_identity(self):
        a,b = tuple(range(16)),tuple(range(16))
        self.assertIsNot(a,b)
        self.assertEqual(a,b)
        self.assertTrue(x.check({2:a,1:b},a,2))
        self.assertFalse(x.check({2:a,1:b},b,2))
        self.assertFalse(x.check({2:a,1:a},a,2))
        self.assertFalse(x.check({2:a,1:None},a,2))
        self.assertFalse(x.check({2:a},a,2))

    def test_renewal(self):
        old,current,other = (tuple(range(16)) for i in range(3))
        self.assertFalse(x.check({2:old,1:other},current,2))
        self.assertTrue(x.check({2:current,1:other},current,2))
        self.assertFalse(x.check({2:current,1:other},current,0))

    def test_independent_execution(self):
        a = x.Allocation(0,2,2,tuple(range(16)))
        b = x.Allocation(1,1,1,a.numbers)
        log = x.audit(b,[a,b],b.execute())
        self.assertEqual(log['owners'],[2,1])
        self.assertEqual(log['who'],1)
        with self.assertRaises(ValueError):
            x.audit(a,[a,b],b.execute())
        with self.assertRaises(ValueError):
            x.audit(a,[a,b],(a,a.numbers,42))
        with self.assertRaises(ValueError):
            x.audit(a,[a,b],(a,tuple(range(16)),15))


class Measurements(unittest.TestCase):
    def test_archive(self):
        c = s.score(s.load())['counts']
        self.assertEqual(c['source_error']['wrong'],8)
        self.assertEqual(c['source_error']['direct_foreign'],4)
        self.assertEqual(c['targets']['checked_foreign'],0)
        self.assertEqual(c['original']['direct_valid'],c['original']['checked_valid'])
        self.assertEqual(c['joint']['checked_used'],0)
        self.assertEqual(c['actual_first']['full'],c['actual_first']['n'])
        self.assertEqual(c['lost_ref']['checked_used']+c['old_ref']['checked_used'],0)

    def test_tampering(self):
        for mode in ('direct','checked'):
            data = s.load()
            row = data['runs'][0]['rows'][-1]
            row['actions'][mode][2] += 1
            with self.assertRaises(ValueError):
                s.score(data)
        for key in ('who','amount'):
            data = s.load()
            data['runs'][0]['rows'][-1]['actual'][key] += 1
            with self.assertRaises(ValueError):
                s.score(data)
