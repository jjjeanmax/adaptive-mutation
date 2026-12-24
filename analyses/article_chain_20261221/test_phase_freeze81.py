"""No external data needed. Check identity, recovery and committed totals."""
import json
import unittest

from phase_freeze81 import ARTIFACT, Frozen, KINDS, LAB, observe

DIGEST = 'f97435bf6d5f4ea041afc89bf0bcfabc3be0e874983999e9cb2ee80696cd1b89'


class FrozenTests(unittest.TestCase):
    def test_hash(self):
        with self.assertRaises(ValueError):
            Frozen(ARTIFACT, "0" * 64)

    def test_missing_source_and_history_expiry(self):
        model = Frozen(ARTIFACT, DIGEST)
        sources = dict.fromkeys(KINDS, True)
        scope = ('a', 'b')
        for i, reason in enumerate(('incomplete_sources', 'recovering', 'recovering', 'observed')):
            t = i*.2+.1
            event = observe(dict(source='auth', success=True, occurred_s=t, received_s=t))
            result = model.cut(scope, (i+1)*.2, [event], dict(sources, flow=i != 0))
            self.assertEqual(result['reason'], reason)
            self.assertEqual(len(result['possible']), 1 if i == 3 else 6)
            if i != 3:
                self.assertIsNone(result['top'])

    def test_empty_window_is_inconclusive(self):
        result = Frozen(ARTIFACT, DIGEST).cut(('s', 't'), .2, [], dict.fromkeys(KINDS, True))
        self.assertEqual(result['possible'], list(range(6)))
        self.assertEqual(result['reason'], 'empty_window')

    def test_matched_totals(self):
        original = json.loads((LAB/'phase_replay'/'result.json').read_bytes())
        profiles = ('nominal', 'higher_legit', 'slower_agent')
        for key, expected in (('P1', 22462), ('P1_argmax', 22702),
                              ('shares', 23346), ('selective', 17008)):
            correct = 0
            for profile in profiles:
                group = original[profile]
                data = group['methods'][key]
                cm = data['all']['confusion']
                self.assertEqual(sum(sum(row) for row in cm), 8640)
                self.assertEqual(sum(row[i] for i, row in enumerate(cm)),
                                 sum(r[key][0] for r in group['per_run']))
                self.assertEqual(sum(row[6] for row in cm),
                                 sum(r[key][1] for r in group['per_run']))
                self.assertEqual(data['S0']['n'], 1440)
                correct += data['all']['correct']
            self.assertEqual(correct, expected)

    def test_phase_breakdown_and_paired_runs(self):
        data = json.loads((LAB/'phase_replay'/'result.json').read_bytes())
        delta = [0]*6
        for profile, expected in (('nominal', [28, 1, 7]), ('higher_legit', [28, 0, 8]),
                                  ('slower_agent', [17, 0, 19])):
            m = data[profile]['methods']
            for q in range(6):
                def hits(method):
                    return m[method]['all']['confusion'][q][q]
                delta[q] += hits('shares') - hits('P1_argmax')
            families = {}
            for row in data[profile]['per_run']:
                family, mode = row['run_id'].rsplit('-', 1)
                families.setdefault(family, {})[mode] = row['shares'][0] - row['P1_argmax'][0]
            self.assertTrue(all(set(pair) == {'static','mutated'} for pair in families.values()))
            counts = [sum((int(sum(pair.values()) > 0) - int(sum(pair.values()) < 0)) == sign
                          for pair in families.values()) for sign in (1, 0, -1)]
            self.assertEqual(counts, expected)
        self.assertEqual(delta, [428, -234, -63, 442, 18, 53])


if __name__ == '__main__':
    unittest.main()
