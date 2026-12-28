"""Differential checks for lookup, missing fields, time ties and unknown inputs."""
import importlib.util
from pathlib import Path
import sys
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_outcome_history import Note

base = Path(__file__).with_name('test_phase_request_incremental.py')
spec = importlib.util.spec_from_file_location('reference265', base)
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)
sys.path.insert(0,str(base.parents[3]/'.venv'/'local297'))
try:
    from phase_request_dense import Incremental
except ModuleNotFoundError as e:
    if e.name!='phase_request_dense':
        raise
    Incremental = None
finally:
    sys.path.pop(0)


@unittest.skipIf(Incremental is None,'build_phase_dense.py required')
class DenseTests(unittest.TestCase):
    def test_existing_histories_against_python(self):
        old = reference.Incremental
        try:
            reference.Incremental = Incremental
            for phase in range(6):
                reference.IncrementalTests().simulate(phase)
        finally:
            reference.Incremental = old

    def test_corrupted_time_and_keys(self):
        q = Call('one','a','GET',0,1)
        for t,call in [(2**200,q),(True,q),(5,q._replace(service=2**199)),
                       (8,q._replace(before='\u2001\t')), (8,q._replace(kind=True)),
                       (8,q._replace(kind=7)), (8,tuple(q))]:
            o = Incremental(reference.model(1),{})
            self.assertEqual(o.continuation(t,call).joint,63)
            self.assertTrue(o.broken)

    def test_missing_lag_and_known_lag(self):
        model = reference.model(0)
        model['phase'] = [[6,-1,1,2],*model['phase'],*reference.model(3)['phase']]
        o = Incremental(model,{})
        for i in range(3):
            token = str(i)
            receipts = (Seen(str(i-1),'x',3*i-1),) if i else ()
            answer = o.continuation(3*i,Call(token,'x','GET',0,2),receipts)
            self.assertEqual(answer.joint,(63,1,8)[i])
            o.close(Result(token,'x',200,False))

    def test_older_receipt_second_line_and_equal_stamps(self):
        model = reference.model(2)
        o = Incremental(model,{('GET',15):(True,1)})
        for tick,key,token in [(1,'x','1'),(1,'y','2'),(2,'z','3'),(3,'y','4')]:
            changes = token=='1'
            note = (Note('1','x','z',2,2,True),) if tick==3 else ()
            q = Call(token,key,'GET',1,0)
            o.continuation(tick,q,notes=note)
            o.close(Result(token,'z' if changes else key,None,False),size=15)
        self.assertFalse(o.broken)
        self.assertEqual(o.snapshot()[0][0][0],(0,1,8))

    def test_sticky_failure(self):
        o = Incremental(reference.model(0),{})
        q = Call('1','a','GET',0,2)
        o.continuation(0,q)
        o.close(Result('1','a',200,False))
        self.assertEqual(o.continuation(1,q).joint,63)
        self.assertTrue(o.broken)
        self.assertEqual(o.continuation(2,q._replace(token='new')).joint,63)


if __name__=='__main__':
    unittest.main()
