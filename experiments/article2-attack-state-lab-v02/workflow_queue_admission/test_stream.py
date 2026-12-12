import unittest

from workflow_queue_lineage.stream import PERIOD_NS
from .stream import AdmissionStream


class AdmissionStreamTest(unittest.TestCase):
    def test_receipt_restores_output_without_rescheduling_the_first_tick(self):
        rows = []
        stream = AdmissionStream('sid1', 'epoch1', 'boot', 0, rows.append)
        p = PERIOD_NS
        receipt = ['sid1', 'epoch1', 'B', 'token', 3, 10, 4]
        stream.ingest({'type': 'snapshot', 'binding': stream.binding, 'revision': 8,
                       'source_ns': p, 'complete': True, 'items': [['B', 'token', 1, receipt]]}, p)
        stream.advance(3*p)
        self.assertEqual([r['point']['B'] for r in rows], [0, 1, 0])
        self.assertEqual([r['basis']['B'] for r in rows], [
            'no_observation', 'admission_three', 'stale_snapshot'])
        self.assertEqual(rows[1]['admission_quality']['B'], {'verified': 1})
        self.assertEqual(rows[1]['version'], 'W-Q4-local-stream/1')


if __name__ == '__main__':
    unittest.main()
