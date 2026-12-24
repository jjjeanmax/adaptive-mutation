"""Checks on all class pairs and the archived summary. No raw cases required."""
import unittest
from confirm91 import combine, RULES, read, HERE
from audit91 import anchors


class CheckAgreement(unittest.TestCase):
    def test_vote_cannot_invent_a_class(self):
        for base in range(7):
            for current in range(7):
                for rule in RULES.values():
                    output = combine(base,current,rule)
                    self.assertIn(output,(current,6))
                    if base==current or current not in rule:
                        self.assertEqual(output,current)
                    else:
                        self.assertEqual(output,6)
        for label in (-1, True, 7, None):
            with self.assertRaises(ValueError):
                combine(label,0,(0,1))

    def test_independent_anchor_clock(self):
        # The true phase just before the cut and on delivery can differ.
        log = [[3,4,3,5]]*477
        a,b = list(anchors(log,[0,200000000,400000003],[4,3,5]))[:2]
        self.assertEqual(a[:3],(4,3,False))
        self.assertEqual(b[:3],(3,5,False))

    def test_recipient_counts(self):
        data = read(HERE/'confirm91.json')
        for mode,artifact in data.items():
            prior = read(HERE/(mode+'91_result.json'))
            self.assertEqual(artifact['trace'],prior['trace'])
            for delta,group in artifact['additional_ms'].items():
                a = group['unchanged']
                for result in group.values():
                    self.assertEqual(25920,sum(sum(x['denominators']) for x in result['profiles'].values()))
                    self.assertLessEqual(result['timely'],a['timely'])
                    self.assertLessEqual(result['wrong'],a['wrong'])
                    self.assertLessEqual(result['false_routine'],a['false_routine'])
                    self.assertGreaterEqual(result['unknown'],a['unknown'])
                    self.assertEqual(result['transitions']['n'],2594)
                    self.assertLessEqual(result['transitions']['back'],a['transitions']['back'])
                    self.assertLessEqual(result['wrong']+result['unknown']+result['timely'],25920)


if __name__=='__main__':
    unittest.main()
