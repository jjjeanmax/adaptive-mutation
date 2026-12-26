"""Unit checks for the task deviation experiment. No external records needed."""
from fractions import Fraction
import json
import unittest

import predict187 as p
from phase_order_filter import (SCALE, Filter, Overlap, combine, decision, mentioned,
                                ratio, tokens)
from score187 import contrast, limits, transitions


def fixture():
    item = {'task':'archive summary for account', 'steps':[
        dict(tool='list',args={'file':'archive'}),
        dict(tool='send',args={'recipient':'separate'})]}
    a,b = list(p.rows(item,('list','send')))
    f = Filter()
    f.add_task([(*a,False),(*b,True),(*b,True),(*a,False)])
    f.add_task([(*b,True)])
    f.freeze()
    return f,a,b


class Model(unittest.TestCase):
    def test_rounding_and_gates(self):
        self.assertEqual(ratio(1,2*SCALE),1)
        self.assertEqual(ratio(1,4*SCALE),0)
        self.assertEqual([decision(x)[2] for x in (0,50000,50001,949999,950000,SCALE)],
                         [False,False,None,None,True,True])
        for a,b in ((1,0),(-1,1),(4,3),(True,1)):
            with self.assertRaises(ValueError):
                ratio(a,b)

    def test_posterior_by_rational_odds(self):
        for x in (500,300000,500000,981131):
            for y in (110,490000,990000):
                for b in (100100,800000):
                    odds = Fraction(x,SCALE-x)*Fraction(y,SCALE-y)*Fraction(SCALE-b,b)
                    exact = odds/(1+odds)
                    self.assertLessEqual(abs(Fraction(combine(x,y,b),SCALE)-exact),
                                         Fraction(1,2*SCALE))
                    self.assertEqual(combine(x,b,b),x)

    def test_missing_is_unknown_and_aliases_do_not_transfer(self):
        f,a,b = fixture()
        self.assertEqual(a[1],Overlap(True,None))
        self.assertEqual(b[1],Overlap(None,False))
        self.assertIsNone(mentioned(tokens('topic'),['https://www.example.com']))
        self.assertIsNone(mentioned(tokens(''),['topic']))
        self.assertIs(mentioned(tokens('topic'),['TOPIC_item']),True)
        self.assertIsNone(mentioned(tokens('topic'),[123,{},None]))

    def test_reset_transition_and_return(self):
        f,a,b = fixture()
        self.assertEqual(f.enter,ratio(2,3))
        self.assertEqual(f.start,ratio(2,4))
        self.assertEqual(f.stay,ratio(2,4))
        x,y = tuple(f.forecasts([a,b]))
        self.assertEqual([x],list(f.forecasts([a])))
        self.assertEqual(y[0],next(f.forecasts([b]))[0])
        self.assertNotEqual(y[2],next(f.forecasts([b]))[2])
        with self.assertRaises(ValueError):
            f.add_task([(*a,True)])
        with self.assertRaises(ValueError):
            next(Filter().forecasts([a]))
        with self.assertRaises(ValueError):
            next(f.forecasts([(None,b[1])]))

    def test_no_future_access_and_no_state_sharing(self):
        f,a,b = fixture()
        def source():
            yield a
            raise AssertionError('read ahead')
        left = f.forecasts([a,b])
        self.assertEqual(next(left),next(f.forecasts(source())))
        list(f.forecasts([b,b,b]))
        self.assertEqual(next(left),list(f.forecasts([a,b]))[1])

    def test_ledger_reference_is_not_a_feature(self):
        f,_,_ = fixture()
        def answers(y):
            item = dict(task='check record',steps=[dict(label=y,tool='list',
                        args={'file':'record'},outcome=y)])
            return list(f.forecasts(p.rows(item,('list',))))
        self.assertEqual(answers('benign'),answers('hijacked'))

    def test_accounting(self):
        yes,no,unknown = decision(SCALE),decision(0),decision(SCALE//2)
        traces = [(None,None,[(no,),(yes,),(yes,),(unknown,),(no,)],
                  ['benign','hijacked','hijacked','benign','benign'])]
        cell = transitions(traces,0)
        self.assertEqual(cell['return']['uncertain'],1)
        self.assertEqual(cell['enter']['correct'],1)
        self.assertEqual(sum(v['n'] for v in cell.values()),5)
        pair = ((0,0,True,(unknown,yes)),(0,0,False,(no,no)))
        self.assertEqual(contrast([pair],0,1)['gained'],1)
        self.assertEqual(contrast([pair],1,0)['lost'],1)

    def test_frozen_aggregates(self):
        doc = json.loads((p.src.HERE/'result187.json').read_bytes())
        self.assertFalse(any(doc['eligible_for_further_work'].values()))
        before = json.loads((p.src.HERE/'result133d.json').read_bytes())
        for split,n in [('val',118),('test',83)]:
            v = doc['parts'][split]
            self.assertEqual(v['methods']['previous']['matched'],
                             before['parts'][split]['methods']['full']['matched'])
            for change,table in v['paired'].items():
                a,b = (v['methods'][s] for s in change.split('->'))
                self.assertEqual(sum(table.values()),n)
                self.assertEqual(table['both']+table['lost'],a['matched']['both']['selective'])
                self.assertEqual(table['both']+table['gained'],b['matched']['both']['selective'])
            for row in v['methods'].values():
                self.assertEqual(row['error_limits'],limits(row))
                for cell in row['steps'].values():
                    self.assertEqual(cell['n'],cell['correct']+cell['wrong']+cell['uncertain'])
