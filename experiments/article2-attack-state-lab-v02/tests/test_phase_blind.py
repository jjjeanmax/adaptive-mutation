"""Only transport and scoring contracts, without external data."""
import unittest
from phase_replay.blind_windows import CUT, MODELS, digest, pack, parse, predict, symbols
from phase_replay.blind_review import review

SOURCES = dict(http=True,auth=True,flow=True)
KEY = dict(session='012345678901',task='012345678912')
OTHER = dict(KEY,task='098765432101')


def message(task=KEY, k=1):
    return dict(task,window=k,sources=SOURCES,events=[])


def seal(rows,tasks):
    events = b''.join(map(pack,rows))
    plan = pack(dict(version='blind-windows/1',models=MODELS,observation_sha256=digest(events),tasks=tasks))
    return plan,digest(plan),events


def synthetic_review(spans, calls):
    """Fixed answers exercise scoring only, not the models."""
    plan,pin,_ = seal([message(k=k+1) for k in range(len(calls))], [dict(KEY,windows=len(calls))])
    rows = []
    for k,q in enumerate(calls,1):
        ans = dict(possible=[q], reason='supported', probabilities=[float(i==q) for i in range(6)])
        rows.append(dict(KEY, window=k, answers=dict.fromkeys(MODELS, ans)))
    output = pack(dict(version='blind-decisions/1',plan_sha256=pin,models=MODELS,rows=rows))
    labels = pack(dict(KEY, intervals=[dict(start_ns=a,stop_ns=b,phase=q) for a,b,q in spans]))
    return review(plan,pin,output,digest(output),labels,digest(labels))


class BlindTransitionTests(unittest.TestCase):
    def test_fragmentation_does_not_change_hit_or_pair(self):
        spans = [(0,250_000_000,0), (250_000_000,3*CUT,1)]
        split = [spans[0], (250_000_000,325_000_000,1), (325_000_000,3*CUT,1)]
        report = synthetic_review(spans,[0,1,1])
        self.assertEqual(report['tasks'],synthetic_review(split,[0,1,1])['tasks'])
        self.assertEqual(report['eligible_pairs'],1)
        self.assertEqual(report['paired_hits_by_cut_250ms'],dict.fromkeys(MODELS,1))
        guessed = synthetic_review(spans,[1,1,1])
        self.assertEqual(guessed['hits_by_cut_250ms'],dict.fromkeys(MODELS,1))
        self.assertEqual(guessed['paired_hits_by_cut_250ms'],dict.fromkeys(MODELS,0))

    def test_left_limit_and_strict_previous_cut(self):
        # A cut coincident with a change labels the old state but is not strictly earlier.
        spans = [(0,2*CUT,0), (2*CUT,4*CUT,1)]
        report = synthetic_review(spans,[1,0,1,1])
        self.assertEqual(report['results']['ordered']['correct'],3)
        self.assertEqual(report['eligible_pairs'],1)
        self.assertEqual(report['paired_hits_by_cut_250ms']['ordered'],0)
        # At the start of the preceding episode the left limit still belongs to q0.
        short = synthetic_review([(0,CUT,0),(CUT,350_000_000,1),(350_000_000,3*CUT,2)],[1,2,2])
        self.assertEqual((short['changes'],short['without_opportunity'],short['no_prior_cut']),(2,1,2))
        self.assertEqual(short['eligible_pairs'],0)
        self.assertEqual(short['paired_hits_by_cut_250ms']['ordered'],0)

    def test_exact_deadline_included_but_episode_end_excluded(self):
        for t,hits in [(350_000_000,1),(349_999_999,0)]:
            r = synthetic_review([(0,t,0),(t,4*CUT,1)],[0,0,1,1])
            self.assertEqual(r['paired_hits_by_cut_250ms']['ordered'],hits)
        last = synthetic_review([(0,250_000_000,0),(250_000_000,2*CUT,1)],[0,1])
        self.assertEqual(last['results']['ordered']['correct'],2)
        self.assertEqual((last['without_opportunity'], last['eligible_pairs']),(1,0))
        self.assertEqual(last['hits_by_cut_250ms']['ordered'],0)

    def test_subwindow_gap_counted_once_and_breaks_adjacency(self):
        spans = [(0,250_000_000,0),(250_000_000,260_000_000,None),
                 (260_000_000,275_000_000,None),(275_000_000,3*CUT,1)]
        r = synthetic_review(spans,[0,1,1])
        self.assertEqual((r['unlabelled'],r['unlabelled_intervals'],r['unlabelled_ns']),(0,1,25_000_000))
        self.assertEqual(r['changes'],0)


class BlindTests(unittest.TestCase):
    def setUp(self):
        self.tasks = [dict(KEY,windows=2),dict(OTHER,windows=1)]
        self.rows = [message(),message(OTHER),message(k=2)]
        self.rows[0]['events'] = [dict(source='auth',success=True,occurred_ns=0,received_ns=90)]
        self.input = seal(self.rows,self.tasks)

    def test_interleaving_and_order(self):
        a,b,c = parse(predict(*self.input))['rows']
        self.assertEqual(a['answers'],parse(predict(*seal([self.rows[0]],
                         [dict(KEY,windows=1)])))['rows'][0]['answers'])
        self.assertEqual(b['answers'],parse(predict(*seal([self.rows[1]],
                         [dict(OTHER,windows=1)])))['rows'][0]['answers'])
        self.assertEqual(c['answers']['ordered']['reason'],'empty_window')

    def test_unrostered_wrong_gap_and_duplicates(self):
        for rows in (self.rows[:2],self.rows*2,self.rows[::-1],
                     [dict(self.rows[0],task='999999999999'),*self.rows[1:]]):
            with self.assertRaises(ValueError):
                predict(*seal(rows,self.tasks))
        with self.assertRaises(ValueError):
            parse(b'{"x":0,"x":1}')

    def test_hidden_label_or_purpose_rejected(self):
        for key in ('phase','incident','mandate'):
            rows = [dict(self.rows[0],**{key:'test'}),*self.rows[1:]]
            with self.assertRaises(ValueError):
                predict(*seal(rows,self.tasks))
        self.rows[0]['events'][0]['phase'] = 1
        with self.assertRaises(ValueError):
            predict(*seal(self.rows,self.tasks))

    def test_clock_cut_and_missing_source(self):
        e = dict(source='auth',success=True,occurred_ns=0,received_ns=CUT)
        self.assertEqual(list(symbols([e],2,SOURCES))[0][0],.2)
        with self.assertRaises(ValueError):
            list(symbols([e],1,SOURCES))
        with self.assertRaises(ValueError):
            list(symbols([e],2,dict(SOURCES,auth=False)))
        rows = [dict(message(),sources=dict(SOURCES,http=False))]
        result = parse(predict(*seal(rows,[dict(KEY,windows=1)])))
        for answer in result['rows'][0]['answers'].values():
            self.assertEqual(answer['possible'],list(range(6)))
            self.assertEqual(answer['reason'],'missing_source')

    def test_labels_only_after_prediction(self):
        plan,pin,observations = self.input
        answers = predict(plan,pin,observations)
        label = dict(KEY,intervals=[dict(start_ns=0,stop_ns=CUT,phase=0),
                                   dict(start_ns=CUT,stop_ns=CUT*2,phase=1)])
        labels = pack(label)+pack(dict(OTHER,intervals=[dict(start_ns=0,stop_ns=CUT,phase=None)]))
        report = review(plan,pin,answers,digest(answers),labels,digest(labels))
        self.assertEqual(report['changes'],1)
        self.assertEqual(report['unlabelled'],1)
        self.assertEqual((report['unlabelled_intervals'],report['unlabelled_ns']),(1,CUT))
        self.assertEqual((report['no_prior_cut'],report['without_opportunity']),(1,1))
        for data in report['results'].values():
            self.assertEqual([sum(row) for row in data['confusion']],[1,1,0,0,0,0])
        for arg in (0,2,4):
            args = [plan,pin,answers,digest(answers),labels,digest(labels)]
            args[arg] += b' '
            with self.assertRaises(ValueError):
                review(*args)
        label['intervals'][1]['start_ns'] += 1
        with self.assertRaises(ValueError):
            review(plan,pin,answers,digest(answers),pack(label),digest(pack(label)))

    def test_modified_observations(self):
        plan,pin,observations = self.input
        with self.assertRaises(ValueError):
            predict(plan,pin,observations+b' ')
        with self.assertRaises(ValueError):
            predict(plan,'0'*64,observations)
