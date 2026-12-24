import unittest

from phase_replay.blind_timing import score, validated, fingerprint
from phase_replay.blind_windows import digest, pack, CUT, MODELS

KEY = dict(session='012345678901',task='012345678912')


def answer(q):
    return dict(possible=[q],reason='supported',probabilities=[float(i==q) for i in range(6)])


def trial():
    plan = pack(dict(version='blind-windows/1',observation_sha256='0'*64,models=MODELS,
                     tasks=[dict(KEY,windows=4)]))
    rows = [dict(KEY,window=k,answers=dict.fromkeys(MODELS,answer(q)))
            for k,q in enumerate([0,1,1,1],1)]
    results = pack(dict(version='blind-decisions/1',plan_sha256=digest(plan),models=MODELS,rows=rows))
    labels = pack(dict(KEY,intervals=[dict(start_ns=a,stop_ns=b,phase=q) for a,b,q in
                  [(0,250_000_000,0),(250_000_000,350_000_000,1),(350_000_000,4*CUT,1)]]))
    events = [dict(KEY,model='ordered',window=k,decision_sha256=fingerprint(row,'ordered'),
                   received_ns=k*CUT+1,error_ns=0) for k,row in enumerate(rows,1)]
    batch = dict(version='phase-delivery/1',mode='retrospective',plan_sha256=digest(plan),
                 results_sha256=digest(results),records=events)
    args = [plan,digest(plan),results,digest(results),labels,digest(labels)]
    return args,batch


def run_trial(args,batch):
    body = pack(batch)
    return score(*args,body,digest(body))['results']


class ReceiverTimingTests(unittest.TestCase):
    def test_partial_delivery_and_tail(self):
        results = run_trial(*trial())
        a,b = results['ordered'],results['background']
        self.assertEqual(a['timely_lower'],[1,2,0,0,0,0])
        self.assertEqual(a['paired_lower'],1)
        self.assertEqual(a['censored'],1)
        self.assertEqual(b['missing'],4)
        self.assertEqual(b['denominators'],a['denominators'])
        self.assertEqual(sum(b['timely_upper']),0)
        self.assertEqual(b['met_counts_lower'],[])

    def test_inclusive_deadline_and_uncertainty(self):
        args,b = trial()
        row = b['records'][1]
        row.update(received_ns=500_000_000)
        r = run_trial(args,b)['ordered']
        self.assertEqual(r['transition_lower'],1)
        row.update(error_ns=1)
        r = run_trial(args,b)['ordered']
        self.assertEqual((r['transition_lower'],r['transition_upper']),(0,1))
        self.assertEqual((r['paired_lower'],r['paired_upper']),(0,1))
        b['records'][0].update(received_ns=250_000_000)
        r = run_trial(args,b)['ordered']
        self.assertEqual((r['paired_upper'],r['timely_upper'][0]),(0,0))

    def test_bad_clock_duplicate_and_binding(self):
        for delta in [dict(task='098765432101'),dict(model='background'),dict(window=3),
                      dict(received_ns=CUT-1),dict(error_ns=-1),dict(received_ns=True)]:
            args,b = trial()
            b['records'][0].update(delta)
            with self.assertRaises(ValueError):
                run_trial(args,b)
        args,b = trial()
        b['records'].append(b['records'][0])
        with self.assertRaises(ValueError):
            run_trial(args,b)
        with self.assertRaises(ValueError):
            score(*args,pack(b),'0'*64)

    def test_invalid_probability_vector(self):
        for vector in [[],[.8,.2,0,0,0,0],[1,1,0,0,0,0],[0,1,0,0,0,0],
                       [float('nan'),1,0,0,0,0]]:
            with self.assertRaises(ValueError):
                validated(dict(answer(0),probabilities=vector),'ordered')
