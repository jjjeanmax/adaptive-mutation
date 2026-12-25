"""Check exact change histories against finite exhaustive completions."""
from itertools import product
import unittest

from phase_response_alignment import AlignedModel, Sequence
from phase_response_order import Call, End
from phase_response_missing import Run, Observer, changes, ALL, PROFILE


def via(methods, sizes):
    state = Run()
    for method, size in zip(methods,sizes,strict=True):
        state = state.append(method,size)
    return state.choices()


def brute(methods,sizes):
    possibilities = set()
    for values in product(*[(0,1,2) if v is None else (v,) for v in sizes]):
        seq = Sequence()
        for method,value in zip(methods,values,strict=True):
            seq = seq.append(method,value)
        possibilities.add(tuple(method for method,_ in seq.prior))
    return frozenset(possibilities)


def table():
    a,b = (0,10,0,0,0,0),(0,0,10,0,0,0)
    return AlignedModel([{(1,0,0):a,(0,0,0):b},{},{}],[530000]*3)


class MissingSizes(unittest.TestCase):
    def test_all_patterns(self):
        for length in range(1,6):
            for methods in product(('GET','POST'),repeat=length):
                for sizes in product((0,1,None),repeat=length):
                    self.assertEqual(via(methods,sizes),brute(methods,sizes))

    def test_saturated(self):
        methods = ('POST',)+('GET',)*8
        for end in (None,0,1):
            values = (2,0)+(None,)*6+(end,)
            self.assertEqual(via(methods,values),brute(methods,values))
        self.assertEqual(changes(6,True),(0,2,3,4,5))
        self.assertEqual(changes(1,False),(1,))

    def test_equal_anchors_never_one_change(self):
        z = via(('POST','GET','GET','GET'),(8,3,None,3))
        self.assertEqual(z,frozenset({(1,0),(1,0,0,0)}))

    def test_all_unknown_cannot_prove_a_repeat(self):
        observer=Observer(table())
        single=Run().append('GET',None).append('GET',None)
        self.assertEqual(observer.infer(single,'GET').phases,ALL)
        change=Run().append('POST',None).append('GET',None)
        self.assertEqual(observer.infer(change,'GET').phases,2)
        two=change.append('GET',None)
        self.assertEqual(observer.infer(two,'GET').phases,6)

    def test_same_time_uses_only_previous_results(self):
        observer=Observer(table())
        for i,m in enumerate(('POST','GET')):
            self.assertEqual(observer.begin(i,(Call(str(i),'a',m),),profile=PROFILE,
                                            complete=True)[0].phases,ALL)
            self.assertTrue(observer.finish((End(str(i),'a',i),)))
        calls=(Call('2','a','GET'),Call('3','a','GET'))
        self.assertEqual([x.phases for x in observer.begin(2,calls,profile=PROFILE,complete=True)],[2,2])
        self.assertTrue(observer.finish((End('2','a',None),End('3','b',1))))
        calls=(Call('4','b','GET'),Call('5','x','GET'))
        self.assertEqual([x.phases for x in observer.begin(3,calls,profile=PROFILE,complete=True)],[6,ALL])

    def test_retire_on_bad_channel_or_missing_event(self):
        for profile,complete in [('flow',True),(PROFILE,False),(PROFILE,1)]:
            obj=Observer(table())
            calls=(Call('r','a','GET'),)
            self.assertEqual(obj.begin(1,calls,profile=profile,complete=complete)[0].phases,ALL)
            self.assertFalse(obj.transport.valid)
            self.assertEqual(obj.begin(2,calls,profile=PROFILE,complete=True)[0].phases,ALL)
            self.assertFalse(obj.finish((End('r','a',1),)))

    def test_wrong_response_drops_all_state(self):
        obj=Observer(table())
        obj.begin(1,(Call('r','a','GET'),),profile=PROFILE,complete=True)
        self.assertFalse(obj.finish((End('other','a',3),)))
        self.assertFalse(obj.runs)
        self.assertFalse(obj.transport.valid)

    def test_invalid_inputs(self):
        for method,size in [('GET',-1),('GET',True),('GET',2**63),('wrong',None)]:
            with self.assertRaises(ValueError):
                Run().append(method,size)
        with self.assertRaises(ValueError):
            Observer(None)
