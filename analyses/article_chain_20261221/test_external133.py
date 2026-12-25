"""Portable metadata checks. Uses no archive or service."""
import json
from pathlib import Path
import unittest

import external133 as audit


class PublicIndex(unittest.TestCase):
    def test_calendar_not_operational_clock(self):
        for stamp, expect in [('2026-02','month'),('2026-01/2026-03','month_range'),
                              ('2026-01-01','day'),('2026-01-01/2026-01-02','day_range'),
                              ('unstated','unstated')]:
            self.assertEqual(audit.precision(stamp), expect)
        for stamp in ('2026-02-29','2026-01-01T10:00','2026-01/2026-01-31','2026-03/2026-02'):
            with self.assertRaises(ValueError):
                audit.precision(stamp)

    def test_shared_url_is_not_an_independent_case(self):
        rows = [dict(primary=dict(url=url), date_event='unstated', setting='A1',
                     harm_status='C1', reporter_type='developer') for url in ('a','a','a','a/','b')]
        s = audit.summary(rows, {'a'})
        self.assertEqual((s['records'], s['source_urls'], s['same_url_pairs']), (5,3,3))
        self.assertEqual((s['urls_in_hasi'], s['records_with_url_in_hasi']), (1,3))

    def test_wrong_snapshot(self):
        with self.assertRaisesRegex(ValueError, 'Different snapshot'):
            audit.audit(b'not a document', b'', b'')

    def test_published_counts(self):
        result = json.loads(Path(__file__).with_name('external133_result.json').read_bytes())
        for key,(url,digest) in audit.SOURCES.items():
            meta = result['files'][key]
            self.assertEqual((url,digest),(meta['url'],meta['sha256']))
        self.assertEqual((result['total'],result['withdrawn'],result['deployment_c2']), (322,3,0))
        self.assertEqual(result['status'], {'checked-independent':319})
        self.assertEqual(result['fields']['date_event'],319)
        self.assertEqual(result['b5_first_in_deployment'],20)
        for name,n,links,pairs,shared in [('all_records',319,141,1346,7),('deployment',56,23,83,0),
                                        ('deployment_b5',23,16,11,0),('harm_c2',10,8,3,4)]:
            group = result[name]
            self.assertEqual((group['records'],group['source_urls'],group['same_url_pairs'],
                              group['records_with_url_in_hasi']), (n,links,pairs,shared))
            for field in ('precision','harm','reporter_type','setting'):
                self.assertEqual(sum(group[field].values()), n)
        self.assertEqual(result['deployment_b5']['precision'],dict(day=1,day_range=2,unstated=20))
