"""Synthetic archives only. Faults affect in-memory copies, never the originals."""
import json
from pathlib import Path
import unittest

import origin110 as audit


class Identity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = audit.logs('watch')

    def test_exact_counts(self):
        actual = audit.audit()
        expected = json.loads(Path(__file__).with_name('origin110_result.json').read_bytes())
        self.assertEqual(actual,expected)
        for k in ('handle','watch'):
            result = actual[k]
            self.assertEqual(result['both_scans_to_first_read_ns']['before'],512)
            self.assertEqual(result['worker_link_before_read'],0)
            self.assertEqual(result['worker_link_after_read_return'],1024)
            self.assertEqual(sum(result['route_comparison'].values()),512)

    def test_directory_alone(self):
        def compare(expected,found):
            return audit.compare_routes([dict(expected=a,observed=b) for a,b in zip(expected,found)])
        self.assertEqual(compare('ab','ab'),'registered')
        self.assertEqual(compare('ab','ba'),'exchanged')
        for identity in ('aa','bb'):
            self.assertEqual(compare('ab',identity),'tie')
            self.assertEqual(compare(identity,'ab'),'tie')

    def altered(self, peer, field, value, message, event=False):
        data = self.data
        row = data[peer][0]
        call = next(r for r in data['calls'] if r['peer']==peer)
        target = row['events'][0] if event else row
        reply = call['reply']['events'][0] if event else call['reply']
        old = target[field]
        try:
            target[field] = reply[field] = value
            with self.assertRaisesRegex(ValueError,message):
                audit.audit_one('watch',data)
        finally:
            target[field] = reply[field] = old

    def test_wrong_inode_even_when_both_transcripts_match(self):
        self.altered('events','ino',self.data['events'][0]['events'][1]['ino'],
                     'creation and directory disagree',True)

    def test_wrong_early_location(self):
        self.altered('events','current','other','creation and directory disagree',True)

    def test_injected_task_to_observer(self):
        data = self.data
        row = data['events'][0]
        call = next(r for r in data['calls'] if r['peer']=='events')
        try:
            row['task'] = call['reply']['task'] = call['request']['task'] = 'synthetic'
            with self.assertRaisesRegex(ValueError,'observer received other fields'):
                audit.audit_one('watch',data)
        finally:
            for d in (row,call['reply'],call['request']):
                del d['task']

    def test_wrong_process_challenge(self):
        self.altered('worker','process','synthetic','process claim')


if __name__=='__main__':
    unittest.main()
