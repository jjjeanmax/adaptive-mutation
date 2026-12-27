import json
import unittest
import score227 as s


class Tests(unittest.TestCase):
    def test_arrival(self):
        times = [1,2,3,4,5,6,7,8,6]
        self.assertEqual(s.timing(times,True,7),(True,True))
        self.assertEqual(s.timing(times,True,6),(True,False))
        self.assertEqual(s.timing(times[:7]+[s.LIMIT,6],True,7),(False,False))
        self.assertEqual(s.timing(times[:8]+[9],False,7),(False,False))
        self.assertEqual(s.timing(times[:6]+[6,8,6],True,7),(False,False))
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            s.timing(times,False,7)

    def test_denominator(self):
        self.assertTrue(s.passed(dict(n=20,correct=16,excluded=1),'correct'))
        self.assertFalse(s.passed(dict(n=19,correct=16,excluded=1),'correct'))
        self.assertFalse(s.passed(dict(n=21,correct=16,excluded=1),'correct'))
        self.assertFalse(s.passed(dict(n=0,correct=0,excluded=0),'correct'))

    def test_record(self):
        data = s.load()
        self.assertEqual(len(data['records']),144)
        for key,(groups,bins) in data['records'].items():
            total = sum(sum(row[0]) for row in groups)
            self.assertEqual(sum(row[-1] for row in bins),total*data['compressed'])
            for sizes,got,masks,ts in groups:
                self.assertEqual(sum(sizes),len(masks))
                s.timing(ts,got,ts[6])

    def test_totals(self):
        doc = json.loads((s.HERE/'score227.json').read_bytes())
        self.assertEqual(doc['records'],s.LOCK)
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['original_delivery'])
        for key,table in doc['stats'].items():
            for col in ('n','timely','correct','excluded','received','common'):
                self.assertEqual(table['all'][col],
                    sum(table[k][col] for k in ('single','both','one')))
                for prefix,total in (('', 'all'),('ordered_','ordered')):
                    self.assertEqual(table[total][col],
                        sum(table[f'{prefix}q{q}'][col] for q in range(6)))
            self.assertEqual(table['timely_pass'],[0,1])
            self.assertEqual(table['ordered_timely_pass'],list(range(6)))
            self.assertEqual(table['all']['n'],6088)
            self.assertEqual(table['pairs']['n'],524)
            if '/queues/' in key and key.endswith('common'):
                prev = doc['stats'][key.replace('/queues/','/base/')]
                self.assertEqual(table['all']['excluded'],prev['all']['excluded']+1)
                self.assertEqual(table['ordered']['excluded'],prev['ordered']['excluded'])
                self.assertGreater(table['all']['timely'],prev['all']['timely'])
                self.assertGreater(table['pairs']['timely'],prev['pairs']['timely'])
