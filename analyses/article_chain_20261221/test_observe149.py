from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import observe149
import review149
import score149b


def dump(d):
    return json.dumps(d).encode('ascii') + b'\n'


def sample(t=10, *, late=False, status=200):
    c = dict(session='s', task='a', version=1, request='r'+str(t), before='line',
             service=1, resource=0, method='GET')
    proof = dict(c, received=t if late else t-3, expires=t+5)
    result = dict(request=c['request'], after='line', status=status, witness=None)
    return [dict(at=t, calls=[c], assignments=[] if late else [proof]),
            dict(at=t, delivered=t+1, results=[result], corroborations=[proof] if late else [])]


def run(records, u=0):
    sink = StringIO()
    observe149.run(map(dump, records), sink, u)
    return list(map(json.loads, sink.getvalue().splitlines()))


class TestRequestStream(unittest.TestCase):
    def test_return_before_finishing(self):
        sink = StringIO()
        a, b = sample()

        def feed():
            yield dump(a)
            self.assertEqual(json.loads(sink.getvalue())['request'], 'r10')
            yield dump(b)

        observe149.run(feed(), sink, 0)
        self.assertEqual(run([a,b]), run(sample(status=403)))
        self.assertEqual(run([a,b]), run(sample(status=None)))

    def test_equal_assignment_is_only_for_later(self):
        before, after = run(sample(late=True) + sample(20))
        self.assertEqual((before['mask'], before['bound']), (63, False))
        self.assertTrue(after['bound'])
        self.assertEqual(after, run(sample()+sample(20))[1])

    def test_uncertain_or_incomplete_delivery(self):
        for records in ([], sample()[:1], sample() + sample(11)):
            with self.assertRaises(ValueError):
                run(records)
        with self.assertRaises(ValueError):
            run(sample() + sample(13), 1)
        self.assertTrue(run(sample() + sample(14), 1)[1]['bound'])
        a, b = sample()
        with self.assertRaises(ValueError):
            run([a, dict(b, results=[])])

    def test_no_truth_or_future_in_intake(self):
        for patch in (dict(phase=3), dict(success=True), dict(incident='x'), dict(at=True)):
            a, b = sample()
            with self.assertRaises(ValueError):
                run([dict(a, **patch), b])
        a, b = sample()
        a['assignments'][0]['received'] = 10
        with self.assertRaises(ValueError):
            run([a, b])

    def test_recorded_output_fits_independent_review(self):
        # Fabricated receiver timestamps only test the schema.
        masks = run(sample() + sample(20, late=True))
        registry = [dict(request='r'+str(t), at=t, session='s', task='a', version=1,
                         finish=t+3) for t in (10,20)]
        receipts = [dict(masks[0], arrival=11)]
        spans = [dict(session='s', task='a', version=1, start=0, end=50, phase=3)]
        with TemporaryDirectory() as folder:
            job = {'uncertainty_ns': 0}
            files = []
            for name, rows in zip(review149.FILES, (masks, receipts, registry, spans)):
                path = Path(folder)/name
                raw = b''.join(map(dump, rows))
                path.write_bytes(raw)
                files.append(path)
                job[name] = sha256(raw).hexdigest()
            plan = Path(folder)/'job'
            plan.write_bytes(dump(job))
            result = review149.review(plan, sha256(dump(job)).hexdigest(), *files)
        self.assertIsNone(result['numeric_thresholds_met'])
        self.assertEqual((result['total'], result['unbound'], result['masks_without_receipt']), (2,1,1))

    def test_recovery_totals(self):
        root = Path(__file__).parent
        data = json.loads((root / 'score149b.json').read_bytes())
        self.assertEqual(data['pinned'], score149b.PIN)
        for tag, c in data['faults'].items():
            g = data['groups']
            self.assertEqual(c['boundary'], g[tag+'/boundary']['unbound'])
            self.assertEqual(c['intact_changed'] + c['neighbour_changed'] + c['boundary_issued'], 0)
            for other in ('other', 'future'):
                self.assertEqual(g[tag+'/'+other], g[tag+'/lost'])
            self.assertLessEqual(g[tag+'/boundary']['right'], g[tag+'/intact']['right'])
            self.assertGreater(g[tag+'/boundary']['right'], g[tag+'/lost']['right'])
            self.assertGreater(g[tag+'/boundary']['excluded'], g[tag+'/lost']['excluded'])
