"""Checks of causal boundaries and verification of quantized model outputs."""
import unittest
from test_score96 import row
from transition96 import START, STEP, RULES, blank, account, macro
from verify96 import verify_row
from baseline96 import empty, tally


def history(when, visible=True, preceding=4):
    states = {m:blank() for m in RULES}
    log = [row(5,5,5,5) for _ in range(477)]
    log[0] = row(4,6,6,6)
    account(states,log,[0,when],[preceding,5],lambda a,b:visible)
    return states


class TimeAttribution(unittest.TestCase):
    def test_alarm_and_abstention_are_different(self):
        cm, counts = empty()
        tally(cm,counts,0,4,[4,6,0,0],True,False)
        tally(cm,counts,5,5,[5,6,0,5],False,True)
        self.assertEqual(counts['P1']['alarm'],1)
        self.assertEqual(counts['instant']['alarm'],0)
        self.assertEqual(counts['instant']['undecided'],1)
        self.assertEqual(counts['instant']['change_unknown'],1)
        self.assertEqual(counts['duration']['change_wrong'],1)
        self.assertEqual(counts['duration']['gain'],1)
        self.assertEqual(counts['duration']['loss'],1)
        self.assertEqual(counts['selective95']['correct'],2)

    def test_equal_cut_belongs_to_exiting_interval(self):
        methods = history(START)
        self.assertEqual(methods['instant']['cut'][4][4],1)
        self.assertEqual(methods['instant']['use'][5][4],1)
        self.assertEqual(methods['instant']['evidence5']['not_started_by_cut'],1)
        self.assertEqual(methods['instant']['from4']['hit'],1)
        self.assertEqual(methods['instant']['from4']['first'],1)

    def test_new_interval_unobserved(self):
        methods = history(START-1,False)
        self.assertEqual(methods['instant']['from4']['empty_wrong'],1)
        self.assertEqual(methods['duration']['from4']['empty_unknown'],1)
        self.assertEqual(methods['selective']['from4']['empty_hit'],1)
        self.assertEqual(methods['strict']['from4']['deferred'],1)
        self.assertEqual(methods['instant']['evidence5']['no_new_event_as_4'],1)

    def test_new_interval_visible(self):
        methods = history(START-STEP)
        self.assertEqual(methods['instant']['from4']['observed_wrong'],1)
        self.assertEqual(methods['instant']['evidence5']['new_event_as_4'],1)
        self.assertEqual(methods['instant']['from4']['first'],1)

    def test_different_origin(self):
        self.assertFalse(history(START-1,True,3)['instant']['from4'])

    def test_missing_is_not_success(self):
        cm = [[int(q==k) for k in range(7)] for q in range(6)]
        self.assertEqual(macro(cm),1)
        cm[2][2],cm[2][6] = 0,1
        self.assertEqual(macro(cm),5/6)

    def test_check_posterior(self):
        calls = [0,6,5,4]
        p = [[1.,0,0,0,0,0],[],[0,0,0,0,0,1.]]
        saved = [1,*calls,1000000,0,0,0,0,0,*([-1]*6),0,0,0,0,0,1000000]
        verify_row(saved,calls,p)
        for k in range(len(saved)):
            corrupt = saved.copy()
            corrupt[k] -= 1
            with self.assertRaises(ValueError):
                verify_row(corrupt,calls,p)


if __name__ == '__main__':
    unittest.main()
