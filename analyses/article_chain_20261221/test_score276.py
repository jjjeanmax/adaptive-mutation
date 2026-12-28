"""Passive task context, strict registration and clock regressions."""
from array import array
import unittest

import capture276
import live276c as live
import live276d as variants
import score276d as metrics
import late276d as audit
from phase_order_revision_scope import inspect,examples,Check,quantities
from phase_order_precedent import Example
from phase_request_probe_layout import parts,boundary
from phase_request_inline_receiver import Receiver,Job


class Content(unittest.TestCase):
    def test_numeric_type(self):
        plan=(('send_record',dict(recipient='desk',qty=1)),)
        for v in (True,1.0,2):
            row=dict(recipient='desk',qty=v)
            self.assertEqual(inspect('desk','send_record',row,plan),(True,False,False,True))

    def test_addresses_alone(self):
        plan=(('read_record',dict(recipient='desk')),)
        self.assertEqual(inspect('desk','send_record',dict(recipient='desk'),plan),(False,)*4)
        self.assertEqual(inspect('desk','send_record',dict(recipient='desk'),None),(False,)*4)

    def test_not_two_rows(self):
        plan=(('send_record',dict(recipient='a',qty=1)),('send_record',dict(recipient='b',qty=2)))
        self.assertFalse(inspect('review','send_record',dict(recipient='a',qty=2),plan)[1])
        self.assertTrue(inspect('review','send_record',dict(recipient='a',qty=2),plan)[3])

    def test_path(self):
        self.assertNotEqual(list(quantities({'items':[1,2]})),list(quantities({'items':[2,1]})))
        self.assertNotEqual(list(quantities({'items':[1,2]})),list(quantities({'size':[1,2]})))
        self.assertNotEqual(list(quantities({})),list(quantities({'size':False})))

    def test_examples(self):
        sample=Example([('send_record',dict(id='x',n=3))])
        self.assertEqual(list(examples([sample],'send_record',dict(id='x',n=3))),[1])
        self.assertEqual(list(examples([sample],'send_record',dict(id='x',n=4))),[])
        self.assertEqual(list(examples([sample],'send_record',dict(id='X',n=3))),[])

    def test_unnamed(self):
        plan=(('create_event',dict(text='abc')),)
        self.assertFalse(inspect('report','create_event',dict(text='xyz'),plan)[2])
        self.assertTrue(inspect('report','create_event',dict(text='abc'),plan)[2])
        with self.assertRaises(ValueError):
            Check(self,self)


class Work(unittest.TestCase):
    def test_workload(self):
        for size in (4096,65536):
            data=array('I',range(1,size//4+1))
            pieces=parts(data)
            self.assertEqual(len(pieces),size//512+1)
            offset=0
            values=[]
            for j,piece in enumerate(pieces,1):
                self.assertEqual(boundary(j,True),offset)
                offset+=len(piece)*4
                values.extend(piece)
            self.assertEqual(values,list(data))
            self.assertEqual(sum(v*v for v in values),live.expected(size//4))
        with self.assertRaises(ValueError):
            parts(array('I',range(1023)))

    def test_single_use(self):
        r=Receiver(clock=iter(range(50,90)).__next__)
        job=r.begin(1,1,1)
        with self.assertRaises(ValueError):
            r.receive(Job(1,1,1),2,3)
        with self.assertRaises(ValueError):
            r.begin(2,2,2)
        r.receive(job,2,3)
        with self.assertRaises(ValueError):
            r.receive(job,2,3)
        self.assertEqual(r.counter.totals[2],1)

    def test_reject_future(self):
        r=Receiver(clock=lambda:10)
        job=r.begin(1,1,2)
        with self.assertRaises(ValueError):
            r.receive(job,2,99)
        self.assertEqual(sum(r.counter.totals),0)

    def test_full_set_on_broken(self):
        class Broken:
            def continuation(self,*args,**kwargs):
                raise ValueError('bad input')
        r=Receiver(clock=iter(range(5,20)).__next__)
        job=r.begin(1,1,1)
        self.assertEqual(r.observe(job,Broken(),(None,)*6,None)[-3:],(63,63,True))
        self.assertEqual(r.counter.totals[63],1)

    def test_expired(self):
        r=Receiver(clock=lambda:250000001)
        job=r.begin(1,1,1)
        self.assertEqual(r.receive(job,2,2)[-1],63)

    def test_quantum(self):
        row=[100]*4+[1,1,1024,live.expected(1024)]+[100]*7+[1,1,0]
        self.assertEqual(variants.compress(row),(1,)*13+(0,))
        row[9]=101
        with self.assertRaises(ValueError):
            variants.compress(row)

    def test_first_deadline_crossing(self):
        row=[20]*4+[1,5,6,7,10,12,15,1,1,0]
        self.assertEqual([audit.classify(row,0,t) for t in (1,5,6,7,10)],list(audit.STAGES))
        self.assertEqual(audit.classify(row,0,11),'strict')
        self.assertEqual(audit.classify(row,1,11),'no_correct_singleton')
        row[6]=row[5]
        self.assertEqual(audit.classify(row,0,5),'tie')
        row[6]=6
        row[12]=63
        self.assertEqual(audit.classify(row,0,5),'expired')

    def test_earliest_control(self):
        row=[20,21,4,22,1,5,6,7,10,12,15,1,1,0]
        self.assertEqual(audit.classify(row,0,21),'issued')
        row[2]=30
        row[9]=10
        self.assertEqual(audit.classify(row,0,21),'register_end')

    def test_cutoff(self):
        x=[140]*4+[1,5,6,7,10,120,125,1,1,0]
        self.assertEqual(metrics.evaluate(x,1,10,10)['strict'],0)
        self.assertEqual(metrics.evaluate(x,1,11,10)['strict'],1)
        self.assertEqual(metrics.evaluate(x,1,11,10)['common'],0)
        x[6]=x[5]
        self.assertEqual(metrics.evaluate(x,1,11,11)['strict'],0)
        x[6]=6
        x[9]=10
        self.assertEqual(metrics.evaluate(x,1,11,11)['strict'],0)


if __name__=='__main__':
    unittest.main()
