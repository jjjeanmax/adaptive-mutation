from itertools import product
from unittest import TestCase
from phase_insert_effect import forecast


class TestEffect(TestCase):
    def test_partial(self):
        keys = frozenset(range(5))
        for state in product((0,1,2), repeat=5):
            full = frozenset(i for i,s in enumerate(state) if s==1)
            free = frozenset(i for i,s in enumerate(state) if s==2)
            result = forecast(keys, full, free, scope=b'v', observed=b'v')
            completions = [frozenset(i for i in keys if x[i]) for x in product((0,1), repeat=5)
                           if all(not x[i] for i in full) and all(x[i] for i in free)]
            self.assertEqual(frozenset.intersection(*completions), result.required)
            self.assertEqual(frozenset.union(*completions), result.possible)
            self.assertEqual(result.outside(keys).category(),'none')

    def test_reject(self):
        keys = frozenset('ab')
        for left,right,seen in [(keys,keys,b's'),(keys,frozenset(),b't'),
                                (frozenset('c'),keys,b's'),(keys,(),b's'),
                                (keys,frozenset(),bytearray(b's'))]:
            x = forecast(keys,left,right,scope=b's',observed=seen)
            self.assertEqual(x.category(),'unknown')
            self.assertEqual(x,(frozenset(),keys))
        with self.assertRaises(ValueError):
            forecast(frozenset(),keys,keys,scope=b's',observed=b's')
