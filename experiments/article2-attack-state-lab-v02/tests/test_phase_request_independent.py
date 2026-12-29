import unittest

from phase_request_arrival import Call, Seen, Result
from phase_request_outcome_history import Note
from phase_request_independent import Split, Worker
from phase_request_ingress import Grant
from phase_request_task_start import Task, Start


class Model:
    disabled = False

    def __init__(self):
        self.items = []

    def issue(self, event, subtype=None):
        self.items.append(event)
        return 2

    def finish(self, token, *, authorizations=None, ordinary=None):
        return bool(authorizations or ordinary)


def ev(t,lane,k):
    return (t, Call(k,lane,'POST',0,3), (), None, None, ())


def close(m,k,line,after):
    return m.finish(k,authorizations=(Grant(k,line,0,after,line!=after),))


class TestSplit(unittest.TestCase):
    def setUp(self):
        self.m = Split(Model)
        self.assertEqual(self.m.issue(ev(1,'x','a')),2)
        self.assertTrue(close(self.m,'a','x','y'))

    def test_delivery_on_other_line(self):
        s = Seen('a','y',2)
        n = Note('a','x','y',2,2,True)
        notification = (1,2)
        self.assertEqual(self.m.issue((3,ev(3,'b','b')[1],(s,),notification,None,(n,))),2)
        self.assertEqual(self.m.active['b'].items[-1][2],())
        self.assertTrue(close(self.m,'b','b','b'))
        self.assertEqual(self.m.issue(ev(5,'y','c')),2)
        self.assertEqual(self.m.active['y'].items[-1][2:],((s,),notification,None,(n,)))
        self.assertEqual(self.m.incoming,self.m.taken)

    def test_failed_neighbour(self):
        self.m.issue(ev(3,'b','b'))
        self.assertFalse(self.m.finish('b',authorizations=()))
        self.assertEqual(self.m.issue(ev(4,'b','c')),63)
        self.assertFalse(self.m.finish('c',authorizations=()))
        self.assertEqual(self.m.issue(ev(5,'y','d')),2)
        self.assertTrue(close(self.m,'d','y','y'))
        self.assertEqual(self.m.issue(ev(6,'unknown','e')),63)

    def test_used_key(self):
        self.assertEqual(self.m.issue(ev(4,'x','b')),63)
        self.assertTrue(self.m.stop_all)

    def test_overlap(self):
        self.assertEqual(self.m.issue(ev(2,'z','b')),2)
        self.assertFalse(close(self.m,'b','z','y'))
        self.assertTrue(self.m.stop_all)

    def test_unmatched_receipt(self):
        r = (2,ev(2,'y','b')[1],(Seen('a','y',1),),None,None,())
        self.assertEqual(self.m.issue(r),63)

    def test_no_third(self):
        self.m.issue(ev(1,'z','b'))
        self.assertTrue(close(self.m,'b','z','z'))
        self.assertEqual(self.m.issue(ev(2,'w','c')),63)

    def test_cross_worker_repeated_token(self):
        self.assertEqual(self.m.issue(ev(4,'b','a')),63)

    def test_time_reversed(self):
        self.assertEqual(self.m.issue(ev(0,'y','r')),63)


class TestWorker(unittest.TestCase):
    def setUp(self):
        self.a = Task('w',1,'one','a',1)
        self.s = Start(self.a,'t',2,3)
        self.msg = ev(4,'a','t')
        self.w = Worker(self.a,Model())

    def open(self):
        self.assertEqual(self.w.issue(self.a,1,self.msg,starts=(self.s,)),2)
        self.assertTrue(close(self.w,'t','a','b'))

    def test_no_start(self):
        self.assertEqual(self.w.issue(self.a,1,self.msg),63)
        self.assertEqual(self.w.issue(self.a,1,self.msg,starts=(self.s,)),63)

    def test_unrelated_start(self):
        for s in (self.s._replace(task=self.a._replace(attempt=2)),
                  self.s._replace(token='z'),self.s._replace(received=4)):
            w = Worker(self.a,Model())
            self.assertEqual(w.issue(self.a,1,self.msg,starts=(s,)),63)

    def test_rotation(self):
        self.open()
        self.assertEqual(self.w.issue(self.a,2,ev(5,'b','u')),2)
        self.assertFalse(close(self.w,'u','b','a'))

    def test_gap(self):
        self.open()
        self.assertEqual(self.w.issue(self.a,3,ev(6,'b','u')),63)
        self.assertTrue(self.w.stopped)

    def test_alias_guard(self):
        self.open()
        self.assertEqual(self.w.issue(self.a,2,ev(5,'a','u')),63)

    def test_lost_open(self):
        self.assertEqual(self.w.issue(self.a,1,self.msg,starts=(self.s,)),2)
        self.assertFalse(self.w.finish('t',authorizations=()))
        self.assertTrue(self.w.stopped)


if __name__ == '__main__':
    unittest.main()
