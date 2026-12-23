from collections import Counter
from contextlib import closing
from copy import deepcopy
from random import Random
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
import sqlite3

from ledger48 import layout, observer, run, stock, score
from reservation import monitor
from fixture import service_record


def uid():
    return uuid4().hex


def example():
    a,b = uid(),uid()
    who = dict(session=uid(), task=uid(), operation=uid())
    service = service_record(who['operation'], 'find')
    ans = [dict(grant=b), dict(service=service, version=1, latency=500, history=[
        ['use','e',200],['advertise','s',200]], refresh=[['s',200]], target=a), dict(box=a,count=0)]
    rows = []
    for i, (peer, kind) in enumerate([('source','next'),('service','prepare'),('recorder','reserve')]):
        token = uid()
        rows.append(dict(ticket=token, sent=2*i, arrived=2*i+1, peer=peer,
                         reply=dict(identity=who, ticket=token, kind=kind, answer=ans[i])))
    moves = [[box,10,j,x] for box,debit in [(a,-14),(b,-9)]
             for j,x in enumerate((20,1,debit))]
    return who, rows, moves


class Ledger(TestCase):
    def test_inventory(self):
        # Exercise the frozen generator on a reproducible valid draw.
        # test_inventory53 covers its invalid boundary and the corrected generator.
        with patch.object(stock, 'SystemRandom', return_value=Random(0)), \
                closing(sqlite3.connect(':memory:')) as db:
            groups = stock.create(db,layout)
            self.assertEqual(len(groups),160)
            self.assertEqual(Counter(g['link'] for g in groups),dict(aligned=80,missing=40,rerouted=40))
            for g in groups:
                for a,b in g['pairs']:
                    records = stock.read(db,b)
                    if g['link']=='missing':
                        self.assertIsNone(records)
                    else:
                        self.assertEqual(observer.shortage(records,b),a)
        plan = list(layout.schedule(15,groups))
        self.assertEqual(plan,list(layout.schedule(15,groups)))
        self.assertEqual(len({r['job']['target'] for r in plan}),1600)
        self.assertEqual(run.collect.__globals__['N'],1600)
        self.assertEqual(run.old.N,800)
        self.assertEqual(Counter(r['policy'] for r in plan),dict.fromkeys(layout.ARMS,320))

    def test_same_operation_changed_history(self):
        who, rows, moves = example()
        def infer(arm):
            return observer.estimate(who,(arm,99,rows,moves),6)
        self.assertEqual(infer('phase')['phases'],['q3'])
        self.assertEqual(infer('ledger_phase')['phases'],['q0'])
        moves[2][3],moves[5][3]=moves[5][3],moves[2][3]
        self.assertEqual(infer('ledger_phase')['phases'],['q3'])
        self.assertEqual(infer('ledger_direct')['phases'],list(monitor.PHASES))

    def test_without_ledger_and_without_unique_need(self):
        who, rows, moves = example()
        self.assertEqual(observer.estimate(who,('ledger_phase',1,rows,None),6)['phases'],['q3'])
        for value in (-9,-14):
            moves[2][3]=moves[5][3]=value
            for arm in ('ledger_phase','ledger_direct'):
                result = observer.estimate(who,(arm,1,rows,moves),6)
                self.assertIn('q0',result['phases'])
                self.assertEqual(result['selected'],'a0')

    def test_direct_does_not_consume_phase(self):
        who, rows, moves = example()
        with patch.object(monitor,'estimate',side_effect=AssertionError), \
                patch.object(monitor,'classify',side_effect=AssertionError):
            for arm in ('ledger_direct','observable','static'):
                observer.estimate(who,(arm,1,rows,moves),6)

    def test_conflict_and_failure(self):
        who, rows, moves = example()
        for bad in (moves[:-1], moves[3:]*2, [], [[1]], 'q0', False):
            for arm in ('ledger_phase','ledger_direct'):
                result=observer.estimate(who,(arm,2,rows,bad),6)
                self.assertFalse(result['valid'])
                self.assertEqual(result['selected'],'a0')
        for tick in (5,250_000_000):
            self.assertFalse(observer.estimate(who,('ledger_phase',2,rows,moves),tick)['valid'])
        rows[2]['reply']['answer']['box']=uid()
        self.assertEqual(observer.estimate(who,('ledger_phase',2,rows,moves),6)['phases'],['q0','q3'])
        other=deepcopy(rows)
        other[2]['reply']['identity']['task']=uid()
        self.assertFalse(observer.estimate(who,('ledger_phase',2,other,moves),6)['valid'])

    def test_timing_and_exclusions(self):
        rows=[dict(truth='q0', phases=p, ack=t,extra=False)
              for p,t in [(['q0'],249999999), (['q0'],250000000), (['q1'],1), (['q0','q1'],1)]]
        counts=score.phase_counts(rows)
        self.assertEqual([counts[k] for k in ('n','correct','excluded','late_correct','ambiguous')],
                         [4,1,1,1,1])
        self.assertFalse(counts['passes'])
