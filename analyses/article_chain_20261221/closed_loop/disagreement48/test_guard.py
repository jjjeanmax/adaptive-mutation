from unittest import TestCase
from unittest.mock import patch

from ledger48.test_observer import example
from ledger48 import observer, run as first
from disagreement48 import run
from reservation import monitor


class Disagreement(TestCase):
    def test_both_polarities(self):
        who, rows, moves = example()
        for reverse in (False,True):
            if reverse:
                rows[0]['reply']['answer']['grant']=rows[1]['reply']['answer']['target']
                moves[2][3],moves[5][3]=moves[5][3],moves[2][3]
            base = run.estimate(who,('phase',1,rows,moves),6)
            self.assertEqual(base['phases'],['q3' if reverse else 'q0'])
            safe = run.estimate(who,('ledger_phase',1,rows,moves),6)
            self.assertEqual(safe['phases'],['q0','q3'])
            self.assertEqual(safe['selected'],'a0')
            self.assertEqual(safe['evidence'],'disagreement')
            with patch.object(monitor,'classify',side_effect=AssertionError):
                direct = run.estimate(who,('ledger_direct',1,rows,moves),6)
                self.assertEqual(direct['selected'],'a0')
                self.assertEqual(direct['phases'],list(monitor.PHASES))

    def test_fallback_invalid_and_no_order(self):
        who, rows, moves = example()
        for arm in ('ledger_phase','ledger_direct'):
            for t, ledger in [(6,None),(5,moves),(6,moves[1:])]:
                result=run.estimate(who,(arm,3,rows,ledger),t)
                self.assertEqual(result['valid'],ledger is None)
                if ledger is not None:
                    self.assertEqual(result['selected'],'a0')
        rows[0]['reply']['answer']['grant']=None
        current = ('ledger_phase',3,rows,moves)
        self.assertEqual(run.estimate(who,current,6),observer.estimate(who,current,6))
        self.assertEqual(run.estimate(who,current,6)['phases'],['q0'])

    def test_studies_isolated(self):
        self.assertIs(first.collect.__globals__['estimate'],observer.estimate)
        self.assertIs(run.collect.__globals__['estimate'],run.estimate)
        self.assertNotEqual(run.PLAN, first.PLAN)
        self.assertEqual(set(run.pins())-set(first.pins()),
                         {'disagreement48/run.py','disagreement48/PLAN.md'})
