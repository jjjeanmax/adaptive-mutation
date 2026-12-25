"""Synthetic local fixtures only. No private records or network access."""
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import review149 as cli


def dump(obj):
    return json.dumps(obj).encode('utf-8')


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.job = Path(temp.name) / 'private_job.json'
        self.paths = [self.job.with_name(f'private_{key}.jsonl') for key in cli.FILES]
        self.masks, self.receipts, self.registry, self.spans = self.rows = [], [], [], []
        for q in range(6):
            scope = dict(task=f'private_{q}', session='private_session', version=1)
            self.spans.append(dict(scope, phase=q, start=0, end=100))
            for j in range(5):
                row = dict(scope, request=f'private_{q}_{j}', at=10)
                self.registry.append(dict(row, finish=90))
                self.masks.append(dict(row, mask=1 << q, bound=True))
                self.receipts.append(dict(self.masks[-1], arrival=20))

    def seal(self, uncertainty=0, raw=None, patch=None, job_extra=b''):
        job = dict(uncertainty_ns=uncertainty)
        for key, path, rows in zip(cli.FILES, self.paths, self.rows, strict=True):
            data = b''.join(dump(row) + b'\r\n' for row in rows)
            data = (raw or {}).get(key, data)
            path.write_bytes(data)
            job[key] = sha256(data).hexdigest()
        data = dump(dict(job, **(patch or {})))[:-1] + job_extra + b'}'
        self.job.write_bytes(data)
        return [str(self.job), sha256(data).hexdigest(), *map(str, self.paths)]

    def call(self, args, valid=True):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args)
        self.assertNotIn('private_', out.getvalue() + err.getvalue())
        if valid:
            self.assertEqual((code, err.getvalue()), (0, ''))
            result = json.loads(out.getvalue())
            self.assertIs(result['provenance_verified'], False)
            self.assertNotIn('all_met', result)
            self.assertTrue(all('both' not in c for c in result['phases'].values()))
            return result
        self.assertEqual((code, out.getvalue(), err.getvalue()), (2, '', 'Invalid review inputs.\n'))

    def test_numeric_only_and_order_independent(self):
        result = self.call(self.seal())
        self.assertEqual(result['total'], 30)
        self.assertIs(result['numeric_thresholds_met'], True)
        self.assertEqual(result['phases']['q0']['timely'], 5)
        self.receipts.reverse()
        self.spans.reverse()
        self.assertEqual(result, self.call(self.seal()))
        self.receipts[-1]['arrival'] = 95
        self.assertTrue(self.call(self.seal())['numeric_thresholds_met'])
        self.receipts[-2]['arrival'] = 95
        self.assertIs(self.call(self.seal())['numeric_thresholds_met'], False)

    def test_incomplete_even_above_cutoffs(self):
        for rows, patch in ((self.receipts, None), (self.registry, dict(finish=None)),
                            (self.masks, dict(bound=False)), (self.masks, dict(version=3)),
                            (self.spans, dict(phase=None)), (self.spans, dict(start=10))):
            with self.subTest(patch=patch):
                original = rows.pop(0)
                if patch:
                    rows.insert(0, dict(original, **patch))
                if rows is self.masks:
                    self.receipts[0].update(patch)
                result = self.call(self.seal())
                self.assertIsNone(result['numeric_thresholds_met'])
                if patch is None:
                    self.assertEqual(result['phases']['q0']['timely'], 4)
                    self.assertEqual(result['masks_without_receipt'], 1)
                if patch:
                    rows.pop(0)
                rows.insert(0, original)
                self.receipts[0].update(self.masks[0])

    def test_empty_files_partial_inputs_and_clock(self):
        self.assertIsNone(self.call(self.seal(5))['numeric_thresholds_met'])
        self.assertTrue(self.call(self.seal(4))['numeric_thresholds_met'])
        self.receipts.clear()
        self.assertEqual(self.call(self.seal())['missing_arrival'], 30)
        self.masks.clear()
        self.assertEqual(self.call(self.seal())['missing_prediction'], 30)
        self.registry.clear()
        self.spans.clear()
        self.assertIsNone(self.call(self.seal())['numeric_thresholds_met'])

    def test_pins_cover_every_byte_and_time(self):
        for file in [self.job, *self.paths]:
            args = self.seal()
            file.write_bytes(file.read_bytes() + b' ')
            self.call(args, False)
        args = self.seal()
        self.seal(uncertainty=1)
        self.call(args, False)
        self.job.unlink()
        self.call(args, False)
        for patch in (dict(extra='private_field'), dict(masks=1)):
            self.call(self.seal(patch=patch), False)
        self.call(self.seal(job_extra=b',"uncertainty_ns":0'), False)
        for u in (-1, False, 0.1, None):
            self.call(self.seal(u), False)

    def test_malformed_and_duplicate_records(self):
        for rows, name in zip(self.rows, cli.FILES, strict=True):
            rows.append(rows[0])
            self.call(self.seal(), False)
            rows.pop()
            obj = dump(rows[0])
            for raw in (obj[:-1]+b',"task":"private_0"}', obj+b'\n\n', b'private_bad',
                        b'\xff', b'[]', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e4}'):
                self.call(self.seal(raw={name: raw}), False)

    def test_receipt_must_match_exactly(self):
        for field, bad in dict(at=9, task='other', version=2, session='other',
                               request='absent', mask=2, bound=False, arrival=9).items():
            old = self.receipts[0][field]
            self.receipts[0][field] = bad
            self.call(self.seal(), False)
            self.receipts[0][field] = old

    def test_invalid_types_and_fields(self):
        for rows, patch in ((self.receipts, dict(mask=True)), (self.receipts, dict(bound=1)),
                            (self.receipts, dict(arrival=None)), (self.receipts, dict(version=True)),
                            (self.masks, dict(arrival=None)), (self.registry, dict(version=True)),
                            (self.masks, dict(request=[])), (self.receipts, dict(request={})),
                            (self.spans, dict(phase=False)), (self.spans, dict(task='private_0 ')),
                            (self.registry, dict(request=[])), (self.receipts, dict(extra=1))):
            old = rows[0]
            rows[0] = dict(old, **patch)
            self.call(self.seal(), False)
            rows[0] = old


if __name__ == '__main__':
    unittest.main()
