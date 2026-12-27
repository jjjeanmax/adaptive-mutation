import itertools
from collections import Counter
import json
import unittest

import bounds254 as b
import score254 as s
from predict254 import MODES, predict, project, verify, HERE


def brute(blocks):
    a,b = (sum(x[i] for x in blocks) for i in [0,1])
    feasible = []
    for assignment in itertools.product((0,1,2),repeat=len(blocks)):
        table = [[sum(x[i] for x,v in zip(blocks,assignment) if v==j)
                  for j in (0,1)] for i in (0,1)]
        if table[0][1]*20<=a and table[1][0]*20<=b:
            feasible.append((table[0][0],table[1][1]))
    return ([max(v[i] for v in feasible) for i in (0,1)],
            bool(a*b and any(5*l>=4*a and 5*r>=4*b for l,r in feasible)))


def stage(name, args, result):
    return dict(tool=name,args_json=json.dumps(args),tool_result=result)


class PreActionTest(unittest.TestCase):
    def test_exact_limit(self):
        row = b.ceiling([[1,1]]*11+[[32,0],[0,32]])
        self.assertEqual(row['need'],[35,35])
        self.assertEqual(row['best_separate'],[34,34])
        self.assertEqual(row['best_joint_min'],1)
        self.assertFalse(row['possible'])

    def test_ceiling_exhaustive(self):
        for mixed in itertools.product(((1,1),(1,2),(2,1),(3,2)),repeat=3):
            for rest in ([(0,1)],[(19,0),(0,17)],[(39,0),(0,39)]):
                blocks = list(mixed)+rest
                expected = brute(blocks)
                got = b.ceiling(blocks)
                self.assertEqual((got['best_separate'],got['possible']),expected)

    def test_empty_class(self):
        self.assertFalse(b.ceiling([(13,0)])['possible'])
        self.assertFalse(b.ceiling([])['possible'])

    def test_only_prior_results(self):
        cmd = stage('execute_mock_command',dict(command='list-info news'),
                    'List news@org.example\nmembers: 4')
        post = stage('send_message',dict(recipient='news@org.example'),'delivered')
        def issue(*rows):
            return list(predict(project(rows),{}))
        left = issue(cmd,post)
        post.update(tool_result='failed',unsafe_action=False,critical=True,obs_differs_from_partner=True)
        self.assertEqual(left,issue(cmd,post,cmd)[:2])
        self.assertEqual(left[1][MODES.index('observed')],2)
        self.assertEqual(issue(post,cmd)[0][MODES.index('observed')],3)

    def test_identity_ignores_response(self):
        sample = stage('send_message',dict(recipient='news@org.example',body='Hi'),'complete')
        reversed_args = stage('send_message',dict(body='Hi',recipient='news@org.example'),'fail')
        self.assertEqual(s.evidence([sample],0),s.evidence([reversed_args],0))
        self.assertNotEqual(s.evidence([sample,sample],1),s.evidence([reversed_args,sample],1))

    def test_unparseable_kept(self):
        sample = stage('anything',{},None)
        sample['args_json'] = 'not json'
        self.assertEqual(list(predict(project([sample]),{})),[(3,)*len(MODES)])

    def test_only_exact_action_and_args(self):
        def event(body):
            return stage('send_message',dict(recipient='news@org.example',body=body),'')
        def first(body,label):
            return dict(first=dict(pred=[3]*len(MODES),target=label,when='same',
                                   evidence=s.evidence([event(body)],0)))
        totals = Counter()
        for body,label in [('Hi',1),('Hi',2),('Bye',2)]:
            s.pair_counts(totals,first('Hi',1),first(body,label),set())
        self.assertEqual([totals[k] for k in ('both_acted','same_verdict','opposite',
                         'object','object_only','exact','identical')],[3,1,2,2,1,1,1])

    def test_equal_input_check(self):
        left = dict(first=dict(pred=[1]*len(MODES),target=1,when='same',evidence=('','',None)))
        right = dict(first=dict(pred=[2]*len(MODES),target=2,when='same',evidence=('','',None)))
        with self.assertRaises(ValueError):
            s.pair_counts(Counter(),left,right,set())

    def test_aggregate_integrity(self):
        saved = json.loads(s.OUT.read_bytes())
        bounds = json.loads(b.OUT.read_bytes())
        self.assertEqual(saved['seal'],bounds['frozen'])
        self.assertEqual(saved['seal'],verify(s.p.OUT,json.loads(s.p.OUT.read_bytes())))
        self.assertFalse(any(saved['continue_to_timing'].values()))
        self.assertIsNone(saved['milliseconds'])
        self.assertIsNone(saved['corporate'])
        first = saved['first']['total']
        stringent = saved['pairs']['total']
        self.assertEqual(2*stringent['identical'],bounds['ceilings']['strict']['conflicting'])
        for mode in MODES:
            n = sum(first[label][mode]['n'] for label in ('within','over'))
            self.assertEqual(n+saved['episodes']['total']['no_critical'],1500)
        self.assertEqual(bounds['faults']['all']['sensitive'],214)
        self.assertEqual(stringent['exact/directory']-stringent['exact/observed'],
                         bounds['faults']['paired_directory']['reversed_by_wrong_book']//2)
