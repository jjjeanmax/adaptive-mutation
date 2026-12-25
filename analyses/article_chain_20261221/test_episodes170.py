"""Fictitious episode checks. Real 161 code, no measured times or incidents."""
import json
from io import BytesIO
import unittest

import episodes170 as e
import matched163 as m
from test_matched163 import example, sample, dump, update


def rows(values):
    return b''.join(map(dump,values))


def span(task, start, end, phase, version=1):
    return dict(session='s',task=task,version=version,start=start,end=end,phase=phase)


def between_requests(split):
    unit = 100_000_000
    tape = []
    for t,svc,task in [(10,1,'r'),(20,2,'r'),(30,2,'r'),(40,1,'i'),(50,2,'i')]:
        tape.extend(sample(t*unit,service=svc,task=task))
    raw = rows(tape)
    sink = BytesIO()
    seal,_ = m.base.produce(BytesIO(raw),sink,0)
    answers = e.original._rows(sink.getvalue())
    receipts = [dict(x,arrival=x['at']+1) for x in answers]
    apps = [dict(x,applied=x['at']+2,use_low=x['at']+3,use_high=x['at']+4) for x in receipts]
    scope = [{k:v for k,v in x.items() if k in m.FIELDS} for x in answers]
    roster = [dict(x,finish=x['at']+7,valid_until=x['at']+8) for x in scope]
    states = [(39,41,1),(41,43,2),(43,45,3),(45,47,4),(47,49,5),(49,52,1)] if split else [(39,52,1)]
    spans = [span('r',unit,80*unit,0)]+[span('i',a*unit,b*unit,q) for a,b,q in states]
    data = dict(stream=raw,completion=dump(seal),masks=sink.getvalue(),
                receipts=rows(receipts),registry=rows(roster),intervals=rows(spans),
                applications=rows(apps))
    pair = dict(case='hidden_case',regular=scope[2],incident=scope[4],
                method='GET',service=2,resource=0)
    plan = dict(profile=m.base.PIN,clock='original',uncertainty_ns=0,pairs=[pair])
    return plan,data


class Episodes(unittest.TestCase):
    def test_silent_intervals_and_reentry(self):
        plan,a = between_requests(False)
        other,b = between_requests(True)
        self.assertEqual(plan,other)
        self.assertEqual(m.base.audit(a,0),m.base.audit(b,0))
        left = m.audit(plan,a)
        self.assertEqual(left,m.audit(other,b))
        self.assertEqual(left['cases_all_timely'],1)
        self.assertIsNone(left['full_numeric_thresholds'])
        old,new = (e.summarize(x,0,True) for x in (a,b))
        self.assertEqual((old['total']['n'],old['transitions']['n']),(2,0))
        self.assertEqual((new['total']['n'],new['transitions']['n']),(7,5))
        self.assertEqual(new['total']['no_requests'],4)
        self.assertEqual(new['transitions']['no_request_either'],5)
        self.assertEqual(new['transitions']['new_timely'],1)
        self.assertEqual(new['transitions']['both_timely'],0)
        self.assertEqual(new['edges']['q5->q1']['new_timely'],1)
        self.assertEqual(old['phases']['q1']['late'],1)
        self.assertEqual(new['phases']['q1']['timely'],1)
        self.assertEqual(new['phases']['q1']['first_delay_ns']['min_lower'],100_000_002)
        self.assertEqual(new['total']['late'],1)
        self.assertEqual(new['total']['any_excluded'],1)
        self.assertNotIn('hidden_case',json.dumps(new))

    def test_no_bridge_over_gaps_unknown_or_replacement(self):
        _,data = example()
        data['intervals'] = rows([span('r',1,20,0),span('r',20,39,0),
            span('r',41,53,1),span('r',53,60,None),span('r',60,71,2),
            span('r',71,80,3,2),span('r',80,91,5,2)])
        m.base.audit(data,0)
        z = e.summarize(data,0,True)
        self.assertEqual((z['total']['n'],z['total']['no_requests']),(5,4))
        self.assertEqual((z['unknown_intervals'],z['gaps'],z['version_changes']),(1,1,1))
        self.assertEqual(z['unresolved_requests'],2)
        self.assertEqual(set(z['edges']),{'q3->q5'})
        self.assertEqual(z['phases']['q0']['n'],1)

    def test_boundaries_and_same_session(self):
        _,data = example()
        data['intervals'] = rows([span('i',40,50,1),span('i',50,60,2),
                                  span('i',60,70,3),span('r',40,50,1)])
        m.base.audit(data,0)
        z = e.summarize(data,0,True)
        self.assertEqual(z['unresolved_requests'],5)
        self.assertEqual(z['total']['no_requests'],2)
        self.assertEqual(z['total']['no_resolved_requests'],4)
        self.assertEqual(z['transitions']['no_resolved_either'],2)
        self.assertEqual(z['total']['timely'],0)

    def test_replay_never_certifies_timing(self):
        _,data = between_requests(True)
        z = e.summarize(data,0,False)
        for group in [z['total'],*z['phases'].values()]:
            for field in ('timely','late','timing_unknown','first_delay_ns'):
                self.assertIsNone(group[field])
        for group in [z['transitions'],*z['edges'].values()]:
            self.assertIsNone(group['both_timely'])
            self.assertIsNone(group['new_timely'])
        self.assertEqual(z['total']['any_right'],2)
        for u,live in ((True,True),(-1,True),(1,'replay')):
            with self.assertRaises(ValueError):
                e.summarize(data,u,live)

    def test_unverified_first_use_and_late(self):
        for fields,metric in ((dict(use_low=None),'timing_unknown'),
                              (dict(use_high=52,use_low=52),'late'),
                              (dict(applied=None),'timing_unknown')):
            _,data = example()
            update(data,'applications',4,**fields)
            m.base.audit(data,0)
            q = e.summarize(data,0,True)['phases']['q1']
            self.assertEqual(q[metric],1)
            self.assertEqual(q['first_delay_ns']['n'],0)

    def test_overlap_or_equality_is_not_a_certified_success(self):
        def state(start=0,at=90,arrival=93,applied=96,low=99,margin=2,expiry=102):
            return e._timing((start,105,1,2),dict(at=at,valid_until=105,finish=105),
                dict(arrival=arrival),dict(applied=applied,use_low=low,use_high=low),
                expiry,margin)
        self.assertEqual(state(),('timely',96))
        for kw in (dict(at=91),dict(arrival=94),dict(low=98),dict(expiry=98)):
            self.assertEqual(state(**kw),('timing_unknown',None))
        self.assertEqual(state(expiry=94),('late',None))

    def test_deadline_from_onset_and_delay_bounds(self):
        for delta,wanted in ((-3,'timely'),(-2,'timing_unknown'),(1,'timing_unknown'),(2,'late')):
            t = e.clock.LIMIT + delta
            ans = e._timing((0,t+20,1,2),dict(at=t-10,valid_until=t+9,finish=t+9),
                dict(arrival=t-5),dict(applied=t,use_low=t+6,use_high=t+7),t+12,2)
            self.assertEqual(ans,(wanted,t))
        d = e._cell(True)['first_delay_ns']
        for v in (9,10):
            e._delay(d,v,2)
        self.assertEqual(d,dict(n=2,min_lower=7,max_upper=12,sum_lower=15,sum_upper=23))

    def test_first_proven_application_is_not_first_request(self):
        span_i = (1,100,1,1)
        requests = [dict(request=str(i),session='s',task='i',at=i,version=1,
                         valid_until=80,finish=70) for i in (50,40)]
        answers = {r['request']:dict(r,bound=True,mask=2,arrival=r['at']+1) for r in requests}
        apps = {k:dict(applied=t,use_low=65,use_high=68) for k,t in [('40',60),('50',53)]}
        value = e._episode(span_i,requests,answers,apps,{'40':[80],'50':[80]},0,True)
        self.assertEqual((value['first'],value['result']),(52,'timely'))

    def test_reduced_assignment_preserves_lifetime(self):
        claim = dict(request='q',session='s',task='i',version=1,before='k',received=1,expires=20)
        raw = rows([dict(at=2,calls=[{k:v for k,v in claim.items() if k not in ('received','expires')}],
                         assignments=[claim]),dict(at=2,delivered=3,links=[],confirmations=[claim])])
        self.assertEqual(e._lifetime(raw),{'q':[20]})


if __name__ == '__main__':
    unittest.main()
