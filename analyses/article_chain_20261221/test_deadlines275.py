"""Second count directly on sealed bytes, plus retrospective deadline checks."""
from base64 import b64decode
import json
from pathlib import Path
import zlib
import unittest

import capture275 as c
import deadlines275 as d
import score275 as s


class Frozen(unittest.TestCase):
    def test_digest_and_counts(self):
        capture=json.loads(c.DEST.read_bytes())
        out=json.loads(s.DEST.read_bytes())
        self.assertEqual(out['seal'],c.a.c.digest(c.DEST))
        self.assertEqual(capture['pins'],c.pins())
        self.assertEqual(out['scorer'],c.a.c.digest(Path(s.__file__)))
        for k,record in capture['cases'].items():
            buf=zlib.decompress(b64decode(record[0],validate=True))
            self.assertEqual(len(buf),5*17408)
            original=buf[::5]
            got=buf[3::5]
            self.assertEqual(set(buf[4::5]),{int(k not in c.FAULTS)})
            self.assertEqual(got,original if k in c.FAULTS else bytes(v|1 for v in original))
            for j,name in enumerate(capture['fields'][:-1]):
                masks=buf[j::5]
                stats=out['results'][k][name]
                for label,bit in [('routine',1),('alternative',8)]:
                    ans=stats[label]
                    self.assertEqual(ans['correct'],masks.count(bit))
                    self.assertEqual(ans['excluded'],sum((v&bit)==0 for v in masks))
                    self.assertEqual(ans['n'],ans['correct']+ans['excluded']+ans['ambiguous'])
                self.assertEqual(stats['pair']['both_right'],0)
                self.assertEqual(stats['pair']['both_admissible'],sum((v&9)==9 for v in masks))
        self.assertEqual(out['unchanged_archive'],49*6088)

    def test_minimum_and_limit(self):
        x=d.losses((31,28,27,24,22,1,1,2,1))
        self.assertEqual((x['target'],x['deficit']),(25,3))
        self.assertEqual((x['late_issue'],x['late_or_missing_receipt'],
                          x['late_registration']),(1,3,2))
        self.assertTrue(d.losses((20,16,16,16,16,0,1,0,0))['exclusion_limit_met'])
        self.assertFalse(d.losses((19,16,16,16,16,0,1,0,0))['exclusion_limit_met'])

    def test_recount_full_runs(self):
        controls=json.loads((d.HERE/'score273b.json').read_bytes())
        out=json.loads(d.DEST.read_bytes())
        self.assertEqual(out['seal'],controls['seal'])
        self.assertEqual(out['scorer'],c.a.c.digest(Path(d.__file__)))
        for tag,runs in controls['runs'].items():
            actual=out['measurements'][tag]
            delta={}
            for i,run in enumerate(runs):
                if not all(run):
                    continue
                for q,v in enumerate(run):
                    n=v['n']
                    threshold=n-n//5
                    if v['strict']<threshold or max(v['accepted_excluded'],v['excluded'])>n//20:
                        delta[f'{i}/q{q}']=max(0,threshold-v['strict'])
            self.assertEqual(delta,{k:v['deficit'] for k,v in actual['failed_cells'].items()})
            self.assertEqual(actual['missing'],sum(delta.values()))
            total=actual['all_calls']
            self.assertEqual(total['strict'],controls['calls'][tag]['all']['strict'])
            self.assertEqual(total['correct']-total['strict'],
                             sum(total[k] for k in ('late_issue','late_or_missing_receipt','late_registration')))


if __name__=='__main__':
    unittest.main()
