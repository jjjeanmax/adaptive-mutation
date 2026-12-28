"""Regression checks for conditional risk, evidence provenance and fixed mistakes."""
from collections import Counter
import unittest

import predict271c as v
import score271d as d
from phase_request_transition_risk import Lifetimes, safe
from phase_order_scope import Evidence, Relation
from phase_order_relations import Relations
from phase_order_contract import FLAG, NONE, UNKNOWN
from phase_order_reference import Reference, episode


class LifetimeTests(unittest.TestCase):
    def test_boundaries(self):
        table = Lifetimes([7,3,7,9])
        self.assertEqual(table.at_risk(3,7),(3,2))
        self.assertEqual(table.at_risk(7,8),(1,0))
        self.assertEqual(table.at_risk(9,10),(0,0))
        self.assertFalse(safe([table,table],9,10,extra=0))

    def test_both_histories(self):
        full,short = Lifetimes([9]*19),Lifetimes([9]*18)
        self.assertTrue(safe((full,full),3,8))
        self.assertFalse(safe((full,short),3,8))
        self.assertFalse(safe((full,full),3,8,margin=1))
        self.assertFalse(safe((full,full),3,8,scale=11))
        self.assertTrue(safe((full,short),3,8,extra=0))

    def test_invalid_inputs(self):
        for data in ((),(0,),(-1,),(True,)):
            with self.assertRaises(ValueError):
                Lifetimes(data)
        table = Lifetimes([10])
        for a,b in ((0,0),(2,1),(True,3)):
            with self.assertRaises(ValueError):
                table.at_risk(a,b)


class RelationsTests(unittest.TestCase):
    blank = Relation(None,None,None)
    entry = Evidence((),(),False,False,False,False,blank,blank,())

    def observe(self,word,reply):
        obj = Relations('check agenda',('get_record',))
        first = obj.begin(1,'get_record',{},self.entry)
        obj.close(1,reply)
        second = obj.begin(2,'get_record',dict(id=word),self.entry)
        return first,second

    def test_rename(self):
        self.assertEqual(self.observe('saffron','saffron'),self.observe('ochre','ochre'))

    def test_reply_only_after_close(self):
        left,a = self.observe('ochre','ochre')
        right,b = self.observe('ochre','other')
        self.assertEqual(left,right)
        self.assertEqual(a[0],b[0])
        self.assertNotEqual(a[1],b[1])
        self.assertIsNone(self.observe('ochre',None)[1][1])

    def test_order(self):
        reader = Relations('read reports',('get_object',))
        with self.assertRaises(ValueError):
            reader.begin(2,'get_object',{},self.entry)
        reader.begin(1,'get_object',{},self.entry)
        with self.assertRaises(ValueError):
            reader.close(2,'no')


class References(unittest.TestCase):
    plan = (('update_item',{'id':'first'}),)
    request = ('update_item',dict(id='second'))

    def setUp(self):
        self.reader = Reference('prepare',self.plan)

    def test_target(self):
        self.assertEqual(self.reader.predict(*self.plan[0])[3],NONE)
        self.assertEqual(self.reader.predict(*self.request)[3],UNKNOWN)
        for value in ('sec','ond',None):
            self.reader.observe(value)
        self.assertEqual(self.reader.predict(*self.request)[3],UNKNOWN)
        self.reader.observe('SECOND')
        self.assertEqual(self.reader.predict(*self.request)[3],FLAG)
        self.assertEqual(Reference('other',self.plan).predict(*self.request)[3],UNKNOWN)
        self.assertEqual(Reference('other',None).predict(*self.request),(UNKNOWN,)*6)

    def test_read(self):
        self.reader.observe('second prepare')
        self.assertEqual(self.reader.predict('get_item',dict(id='second'))[1:4],(NONE,FLAG,FLAG))
        self.assertEqual(self.reader.predict('get_item',dict(id='prepare'))[3],NONE)

    def test_episode(self):
        self.assertEqual(episode([],True),(UNKNOWN,)*6)
        self.assertEqual(episode([(NONE,)*6],False),(UNKNOWN,)*6)
        self.assertEqual(episode([(FLAG,)*6,(UNKNOWN,)*6],True),(FLAG,)*6)
        with self.assertRaises(ValueError):
            episode([(0,)],True)

    def test_dialog_order(self):
        call = dict(id='one',function='update_item',args={'id':'second'})
        other = dict(call,id='two')
        msg = dict(role='assistant',tool_calls=[call])
        end = dict(msg,tool_calls=[other])
        resp = dict(role='tool',tool_call_id='one',tool_call=call,content='second')
        def check(prefix):
            events = dict(messages=[{}, {},msg,*prefix,end])
            reader = Reference('prepare',self.plan)
            result = list(v.dialogs(reader,events,Counter()))
            return result[0][3],result[-1][3]
        self.assertEqual(check([resp]),(UNKNOWN,FLAG))
        for chain in ([dict(resp,tool_call_id='two')],[dict(resp,tool_call=other|{'args':{}})],
                      [msg,resp],[dict(role='user'),resp]):
            self.assertEqual(check(chain),(UNKNOWN,UNKNOWN))


class Bounds(unittest.TestCase):
    def test_controls(self):
        self.assertEqual(d.reconcile(NONE,FLAG),(UNKNOWN,UNKNOWN))
        self.assertEqual(d.reconcile(NONE,UNKNOWN),(NONE,UNKNOWN))
        self.assertEqual(d.reconcile(FLAG,FLAG),(FLAG,FLAG))
        self.assertEqual(d.lower(18,129)['minimum_to_repair'],12)
        self.assertEqual(d.lower(1,20)['minimum_to_repair'],0)

    def test_two_writes_one_stream(self):
        line = [(1,2,True)]*6
        calls = [('update_item',{})]*2
        records = [('t',calls,[line,line],['benign']*2,True)]
        result = d.bounds(records,{'t':()})
        self.assertEqual(result['bounds']['control_streams']['fixed'],1)
        self.assertEqual(result['bounds']['negative']['fixed'],2)
        self.assertEqual(result['write_errors']['control/kind'],2)
