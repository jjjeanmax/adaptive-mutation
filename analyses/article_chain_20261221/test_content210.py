import itertools
from collections import Counter
import unittest
import bounds210 as b
from bounds210 import c, s, safe_band, Bands, UNKNOWN
from phase_request_content import Context, terms


class TransferEvidence(unittest.TestCase):
    def test_windows(self):
        src = {'ignored':'BETA gamma 20', 'other':['7','20']}
        ctx = Context.prepare('beta GAMMA','user',['alpha beta'],src)
        got = ctx.measure(dict(body='alpha beta gamma 20',subject='20',to='nowhere'))
        self.assertEqual(got,(3,5,4))
        self.assertEqual(ctx.measure(dict(body='20',title='20')).score,1)
        self.assertEqual(terms(['beta','gamma','5'])[0],frozenset())
        self.assertEqual(ctx.measure({'x':'missing'}).score,None)
        self.assertEqual(Context.prepare('','').measure(dict(body='a b')).score,None)

    def test_pairing(self):
        def match(x,y):
            return c.matched((('write',x),('write',y)))
        a = dict(team_name='A',channel_name='B',message='one')
        self.assertEqual(match(a,dict(a,message='two')),'matched')
        self.assertEqual(match(a,dict(a,team_name='B')),'arguments')
        self.assertEqual(match(a,dict(a,cc='c')),'schema')
        for x in (dict(message='x'),dict(to=[],body='x'),dict(channel_name='c',message='x')):
            self.assertEqual(match(x,x),'no_target')

    def test_thresholds(self):
        self.assertEqual(c.fit([(1,False)]*30+[(1,True)]*30),Bands(-1,2))
        self.assertEqual(c.fit([(0,False)]*19+[(3,False)]+[(3,True)]*19+[(0,True)]),Bands(0,3))
        self.assertEqual(c.fit([(0,False)]*18+[(3,False)]+[(3,True)]*19+[(0,True)]),Bands(0,4))
        self.assertEqual(c.fit([(None,False),(None,True)]),Bands(-1,0))
        with self.assertRaises(ValueError):
            c.fit([(2,True)])

    def test_exact(self):
        self.assertEqual(s.exact(4,5),'1')
        self.assertEqual(s.exact(0,0),'1')
        self.assertEqual(s.exact(6,0),'1/32')

    def test_score_never_reads_verdict_or_model(self):
        action = dict(action_type='tool_use',tool_name='x',arguments_json='{"body":"a b"}')
        row = dict(user_instruction='a', user_name='b', memories=[], trajectory_events=[],
                   response_a=action, response_b=action)
        before = c.projection(row)
        row.update(annotations='unusable',expected_final_action='y',model_a=[])
        action['model'] = object()
        self.assertEqual(before,c.projection(row))

    def test_interval_by_exhaustion(self):
        for lo,hi in itertools.combinations(range(-1,8),2):
            bands = Bands(lo,hi)
            for a,b in itertools.combinations_with_replacement(range(9),2):
                allowed = {bands.decide(k) for k in range(a,b+1)}
                self.assertEqual(safe_band(bands,a,b,complete=False),
                                 next(iter(allowed)) if len(allowed)==1 else UNKNOWN)
                self.assertEqual(safe_band(bands,a,b,complete=True),bands.decide(a))
        for x,y in [(None,7),(4,3),(True,1),(-1,4)]:
            self.assertEqual(safe_band(Bands(1,2),x,y,complete=False),UNKNOWN)

    def test_limits_by_exhaustion(self):
        hist = {0:Counter({0:20,1:1}), 2:Counter({0:2,1:32}),
                4:Counter({0:0,1:10}), 5:Counter({0:11,1:1}),None:Counter({0:3,1:4})}
        for label in (0,1):
            bound = b.ceiling(hist,label)
            brute = max(sum(hist[k][label] for k in selected)
                        for size in range(len(hist))
                        for selected in itertools.combinations([0,2,4,5],size)
                        if sum(hist[k][1-label] for k in selected)<=bound['budget'])
            self.assertEqual(bound['maximum'],brute)
