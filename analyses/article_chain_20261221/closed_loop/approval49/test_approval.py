from contextlib import closing
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
from ledger48.test_observer import example, uid
from ledger48 import layout
from approval49 import observer, stock, run
from reservation.sink import Sink
from reservation.monitor import PHASES
from fixture import service_record


class TestApproval(TestCase):
    def setUp(self):
        self.who,self.records,self.moves = example()
        self.a,self.b = self.moves[0][0],self.moves[-1][0]
        self.h = dict(ref=uid(), binding=dict(self.who), pair=sorted([self.a,self.b]),
                      box=self.a, version=4, events=[[1,0,'issue',self.a],[2,1,'propose',self.b],
                                                   [3,2,'accept',self.b],[4,3,'confirm',self.b]])
        self.packet = dict(movements=self.moves,history=self.h)

    def act(self,policy='ledger_phase',tick=6):
        return observer.estimate(self.who,(policy,0,self.records,self.packet),tick)

    def held(self):
        self.assertEqual(self.act()['phases'],list(PHASES))
        for p in ('ledger_phase','ledger_direct'):
            self.assertFalse(self.act(p)['valid'])
            self.assertEqual(self.act(p)['selected'],'a0')

    def test_decisions(self):
        self.assertEqual(self.act('phase')['phases'],['q0','q3'])
        self.assertEqual(self.act()['phases'],['q3'])
        self.h['events'][3][2]='cancel'
        self.assertEqual(self.act()['phases'],['q0'])
        self.h['events'][2][2]='reject'
        self.held()
        self.h['events'][3][2]='close'
        self.packet['movements']=None
        self.assertEqual(self.act()['phases'],['q0'])
        self.packet.pop('history')
        self.assertEqual(self.act()['phases'],['q0','q3'])
        self.assertEqual(self.act('ledger_direct')['selected'],'a0')

    def test_three_distinct_positions(self):
        self.records[0]['reply']['answer']['grant']=uid()
        self.moves[2][3],self.moves[5][3]=self.moves[5][3],self.moves[2][3]
        self.assertEqual(self.act('phase')['phases'],['q0','q3'])
        self.assertEqual(self.act('observable')['selected'],'a0')
        self.held()

    def test_service_binding(self):
        record = self.records[1]['reply']['answer']
        for k in ('request','reply',0,1,'all'):
            r = record['service'] = service_record(self.who['operation'],'find')
            if k=='all':
                record['service']=service_record(uid(),'retain')
            else:
                item=r[k] if type(k) is str else r['secondary'][k]
                item['id']=uid()
            self.held()
            for policy in ('phase','observable'):
                self.assertFalse(self.act(policy)['valid'])

    def test_controls(self):
        for k in self.who:
            self.packet['history']=dict(self.h,binding=dict(self.who,**{k:uid()}))
            self.held()
        for v in (True,3,5,'4'):
            self.packet['history']=dict(self.h,version=v)
            self.held()
        for update in (dict(pair=[self.a,uid()]),dict(box=uid()),dict(events=self.h['events'][:-1])):
            self.packet['history']=dict(self.h,**update)
            self.held()
        for j,key,value in [(2,1,1),(3,0,False),(1,3,uid()),(0,3,self.b)]:
            h = self.packet['history']=deepcopy(self.h)
            h['events'][j][key]=value
            self.held()

    def test_clock_and_conflict(self):
        for tick in (5,250_000_000):
            self.assertFalse(self.act(tick=tick)['valid'])
        self.assertTrue(self.act(tick=249_999_999)['valid'])
        self.records[2]['reply']['answer']['box']=uid()
        self.assertEqual(self.act()['phases'],['q0','q3'])
        self.assertEqual(self.act('ledger_direct')['selected'],'a0')

    def test_direct_never_classifies(self):
        with patch('reservation.monitor.classify',side_effect=AssertionError):
            for policy in ('observable','ledger_direct'):
                self.assertTrue(self.act(policy)['valid'])

    def test_database(self):
        with TemporaryDirectory() as tmp, closing(Sink(Path(tmp)/'trial.sqlite')) as sink:
            g = stock.create(sink.writer,layout)
            self.assertEqual(len(g),160)
            self.assertEqual(run.collect.__globals__['N'],1600)
            for ref in list(layout.schedule(15,g))[:24]:
                who,box=ref['identity'],ref['job']['target']
                sink.reserve(who,box)
                row = stock.read(sink.reader,box)
                self.assertEqual(row['history']['binding'],who)
                self.assertEqual(observer.destination(row['history'],who,box,ref['grant'],None,None),
                                 ref['expected'])
