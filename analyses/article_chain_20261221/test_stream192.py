from io import BytesIO, StringIO
import json
import unittest

import observe192
from test_review177 import sample, read, rows
from ceilings192 import bound


def records():
    data = read(sample()[1]['stream'])
    for row in data[1::2]:
        row['results'] = [dict(link,status=200,received=row['at']+1) for link in row['links']]
    return data


def run(items):
    output = StringIO()
    observe192.run(BytesIO(rows(items)), output, 0)
    return list(map(json.loads,output.getvalue().splitlines()))


class TestStream(unittest.TestCase):
    def test_receipt_not_used_for_current_call(self):
        full = records()
        original = run(full)
        full[1]['results'][0]['status'] = 404
        self.assertEqual(run(full)[0], original[0])

    def test_release_before_close(self):
        data = records()
        released = []
        class Output(StringIO):
            def flush(self):
                released.append(self.getvalue())
        out = Output()
        def feed():
            for i,row in enumerate(data):
                if i%2:
                    self.assertEqual(len(released), 1+i//2)
                    self.assertEqual(json.loads(released[-1].splitlines()[-1])['at'],row['at'])
                yield rows([row])
        observe192.run(feed(),out,0)

    def test_eval_is_shadow_only(self):
        clean = run(records())
        baseline = run(read(sample()[1]['stream']))
        self.assertEqual([x['mask'] for x in clean],[x['mask'] for x in baseline])
        for x in baseline:
            self.assertEqual(set(x['shadow'].values()),{x['mask']})

    def test_reject_mislinked_receipt(self):
        for k,v in (('received',100),('received',106),('request','other'),
                    ('status',True),('status',0),('after','other'),('phase',0)):
            data = records()
            data[1]['results'][0][k] = v
            with self.assertRaises(ValueError):
                run(data)
        data = records()
        data[1]['results'] *= 2
        with self.assertRaises(ValueError):
            run(data)

    def test_bound_equals_exhaustive_search(self):
        from itertools import product
        for labels in product(range(2),repeat=6):
            rows = [(i//2,y,1-y) for i,y in enumerate(labels)]
            possible = [sum(y for key,y,_ in rows if bits[key])
                        for bits in product(range(2),repeat=3)
                        if not any(z for key,_,z in rows if bits[key])]
            self.assertEqual(bound(rows)['ceiling'], max(possible))


if __name__ == '__main__':
    unittest.main()
