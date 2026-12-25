"""Only invented row identifiers and local aggregate checks are used by tests."""
import json
from pathlib import Path
import tempfile
import unittest

from external132 import HASI, between, overlap, read, reporting_days, summary


def reference(name, *urls, campaign=None):
    row = dict(id=name, sources=[dict(url=x) for x in urls])
    if campaign is not None:
        row['campaignId'] = campaign
    return row


class EvidenceAudit(unittest.TestCase):
    def test_components_and_different_link_types(self):
        rows = [reference('a','1',campaign='X'),reference('b','2',campaign='X'),
                reference('c','3','2'),reference('d','4'),reference('e','5')]
        result = overlap(rows)
        self.assertEqual(result,dict(campaign_pairs=1,shared_url_pairs=1,linked_pairs=2,
                                     components=3,component_sizes=[3,1,1]))
        self.assertEqual(overlap(rows[::-1]),result)

    def test_url_is_literal_and_not_each_occurrence(self):
        a,b = reference('a','r','r','v/'),reference('b','r','v')
        self.assertEqual(between([a],[b]),dict(pairs=1,hasi_records=1,permission_records=1,
                                               shared_urls=1))
        self.assertEqual(summary([a,b])['source_references'],5)
        self.assertEqual(summary([a,b])['distinct_urls'],3)
        with self.assertRaises(ValueError):
            summary([a,a])

    def test_end_day_only(self):
        a = dict(datePrecision='day',occurred='2026-02-28',reported='2026-03-01')
        b = dict(datePrecision='range',occurred='2026-01-01',occurredEnd='2026-01-10',
                 reported='2026-01-13')
        self.assertEqual(reporting_days([a,b,dict(b,datePrecision='separate-dates'),
                                        dict(datePrecision='month',occurred='2026-02')]),[1,3,3])

    def test_input_identity(self):
        with tempfile.TemporaryDirectory() as path:
            p = Path(path)/'copy.json'
            p.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                read(p,HASI)

    def test_snapshot_aggregate(self):
        path = Path(__file__).with_name('external132_result.json')
        result = json.loads(path.read_bytes())
        h = result['hasi']['intrusions']
        p = result['permission']['realized']
        self.assertEqual(h['records']+p['records'],130)
        self.assertEqual(h['shared_url_pairs']+p['shared_url_pairs']+
                         result['cross_register']['pairs'],result['combined']['shared_url_pairs'])
        self.assertEqual((len(result['combined']['component_sizes']),
                          sum(result['combined']['component_sizes'])),(115,130))
        self.assertEqual(h['publication_gaps_days'],[3,44,44,92,97,124])
        self.assertEqual(len(p['field_counts']),20)


if __name__ == '__main__':
    unittest.main()
