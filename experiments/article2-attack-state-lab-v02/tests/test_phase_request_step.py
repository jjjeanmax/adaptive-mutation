"""Exercise the stateful projection independently of the trained tables."""
import unittest
from unittest.mock import patch

from phase_request_streaming import Completed, Estimate, LIMIT, Link
from phase_request_history import Query
from phase_request_series import Intake
from phase_request_step import Options, Prior, Route, StepStream, variants
from test_phase_request_omission_ready import trained
from test_phase_request_prior_prefix import TABLE

SCOPE = ('s','task',1)


def create():
    return StepStream(SCOPE,{},TABLE,({},{}),*trained(True)[:3],(100,)*5)


def run(s,tick,original,*,verb='POST',line='a',service=1,end=None,arrival=None,
        give=True,code=200,other=None,route=None,duplicate=False,count=1):
    end = end or line
    ids = tuple(f'r{tick}.{n}' for n in range(count))
    fields = tuple(Intake(Query(rid,line,0,verb),service) for rid in ids)
    links = tuple(Link(rid,end) for rid in ids)
    routes = {rid:route for rid in ids}
    s.begin(tick,tick*10,fields,complete=True,routes=routes)
    with patch('phase_request_streaming._Past.estimate',return_value=Estimate(original)):
        out = s.issue(tick+1,{},trusted=True)
    if not s.close(links,tick+2,dict.fromkeys(ids,code),verified=True):
        raise AssertionError('close')
    if give:
        for rid in ids:
            receipt = Completed(SCOPE,rid,line,end,other or code,arrival or tick*10+1)
            if not s.receipt(receipt,verified=True):
                raise AssertionError('receipt')
            if duplicate and s.receipt(receipt,verified=True):
                raise AssertionError('duplicate')
    return out[0]


class StepTests(unittest.TestCase):
    def test_one_step_can_never_be_its_own_input(self):
        s = create()
        run(s,10,16)
        self.assertEqual(run(s,20,49),Options(49,16,16,49,49))
        self.assertEqual(run(s,30,49),Options(49,49,16,49,49))
        self.assertEqual(run(s,40,63),Options())
        self.assertEqual(run(s,50,49).repeated,49)

    def test_no_confirmation(self):
        for changed in [dict(give=False),dict(arrival=200),dict(arrival=201),
                        dict(duplicate=True),dict(code=401),dict(other=401),
                        dict(count=2),dict(service=2),dict(line='b'),dict(verb='GET')]:
            s = create()
            run(s,10,16,**changed)
            self.assertEqual(run(s,20,49),Options(*(49,)*5),changed)

    def test_no_order_within_one_group(self):
        s = create()
        run(s,10,16)
        self.assertEqual(run(s,20,49,count=2).once,49)

    def test_rotation_and_scope(self):
        s = create()
        run(s,10,16,end='b')
        run(s,20,1,line='c')
        self.assertEqual(run(s,30,49,line='b').once,16)
        self.assertEqual(run(create(),30,49,line='b').once,49)

    def test_timeout(self):
        for delay in (LIMIT,LIMIT+1):
            s = create()
            run(s,10,16)
            self.assertEqual(run(s,10+delay,49).once,16 if delay==LIMIT else 49)

    def test_current_route_and_previous_description(self):
        for route,target in [(Route(False,True),2),(Route(False,False),3),
                             (Route(True,True),3),(Route(0,1),3),(None,3)]:
            s = create()
            run(s,10,3,verb='GET',route=Route(True,False))
            self.assertEqual(run(s,20,3,verb='GET',service=2,route=route).nested,target)
            self.assertEqual(run(s,30,3,verb='GET',route=Route(False,True)).nested,3)

    def test_future_cannot_repair_or_change_published_answer(self):
        for code in (200,404):
            s = create()
            run(s,10,16)
            current = run(s,20,49,code=code)
            self.assertEqual(run(s,30,49).repeated,16 if code==200 else 49)
            self.assertEqual(current,Options(49,16,16,49,49))

    def test_only_eligible_subset(self):
        for mask in range(1,64):
            r = variants(mask,'POST',1,Prior('POST',1,True,True,False),False)
            self.assertEqual(r.once,16 if mask==49 else mask)
        for mask in (0,64,None,True):
            self.assertEqual(variants(mask,'POST',1,None,False),Options())

    def test_malformed_stream(self):
        s = create()
        s.begin(1,1,(None,None),complete=False)
        self.assertEqual(s.issue(2,{},trusted=True),(Options(),Options()))
        self.assertFalse(s.valid)
