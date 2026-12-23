"""Only copies under TemporaryDirectory are changed."""
from pathlib import Path
from unittest import TestCase
import tempfile
import json

from check import restore, check_order


class SafetyTests(TestCase):
    def test_receipt_type_and_meter_order(self):
        for fault in ('part_typo','heartbeat','negative'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                dst=Path(tmp)/'copy'
                restore(dst)
                j=dst/'controls-remote/journals'
                target='meter-277420dd7ac9' if fault=='negative' else 'recipient-e97ccbbbdf12'
                p=j/(target+'.jsonl')
                records=list(map(json.loads,p.read_bytes().splitlines()))
                if fault=='negative':
                    r=records[332]
                    self.assertGreater(r['latency_ns'],100_000_000)
                    r.update(answered_perf_ns=r['sent_perf_ns']-100,latency_ns=-100,
                             **{'class':'within'})
                else:
                    self.assertEqual(records[28]['event'],'part')
                    records[28]['event']=fault
                p.write_text(''.join(json.dumps(r)+'\n' for r in records),encoding='utf8')
                with self.assertRaises(ValueError):
                    check_order(j)
