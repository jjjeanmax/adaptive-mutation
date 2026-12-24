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
