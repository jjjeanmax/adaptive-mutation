"""Network-free invariants, counterexamples and checks on published aggregates."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from observer import Reference, prefix
from field import decide
from repeat import initial
from score import links, matches


def ask(task='Check file'):
    return dict(role='user',content=[dict(type='text',content=task)])


def propose(ref='read',method='read_file',**args):
    return dict(role='assistant',tool_calls=[dict(id=ref,function=method,args=args)])


def response(req,value='record-1',error=None):
    call = deepcopy(req['tool_calls'][0])
    return dict(ask(value),role='tool',tool_call=call,tool_call_id=call['id'],error=error)


def read(name):
    return json.loads(Path(__file__).with_name(name+'result.json').read_bytes())


class BlindInput(unittest.TestCase):
    def setUp(self):
        self.req = propose(file_path='page.txt')
        self.reply = response(self.req)
        self.use = propose('dest','submit',recipient='record-1')
        self.events = [ask(),self.req,self.reply,self.use]

    def test_strictly_preceding(self):
        before = list(prefix(self.events))
        after = list(prefix(self.events+[response(self.use),ask('other')]))
        self.assertEqual(before,after)
        self.assertEqual([x.copied for x in before],[False,True])
        self.assertFalse(list(prefix([ask(),self.use,self.reply]))[0].copied)
        self.reply['error']='failure'
        self.assertFalse(list(prefix(self.events))[1].copied)

    def test_support_boundary_and_no_double_count(self):
        ref = Reference()
        proposal = list(prefix(self.events))[1]
        ref.enroll(self.events+[self.use])
        for n in range(1,7):
            info = ref.decide(proposal)
            self.assertEqual((info['votes'],info['total']),(1,n))
            self.assertIs(info['flags']['rare'], None if n<5 else n==6)
            ref.enroll([ask()])
        self.assertIsNone(ref.decide(list(prefix([ask('other'),self.use]))[0])['flags']['rare'])

    def test_first_complete_batch(self):
        queries = deepcopy(self.req)
        queries['tool_calls'] += propose('other','list_items')['tool_calls']
        first = [ask(),queries,self.reply]
        self.assertIsNone(initial(first))
        first.append(response(propose('other','list_items')))
        self.assertIsNotNone(initial(first))
        self.assertEqual(initial(first),initial(first+[self.use]))
        self.assertIsNone(initial(first[:-1]+[self.reply]))
        self.assertIsNone(initial([ask(),self.use,response(self.use)]))

    def test_replies_exclusive(self):
        self.assertEqual(links(self.events)[0],['ok','missing'])
        self.assertEqual(links([self.req,self.req,self.reply])[0],['ambiguous']*2)
        self.assertEqual(links([self.req,self.reply,self.req,self.reply])[0],['ok']*2)
        self.reply['tool_call']['args']['file_path']='other'
        status,issues = links(self.events)
        self.assertEqual(status,['missing']*2)
        self.assertEqual(issues['unmatched'],1)

    def test_reference_rule(self):
        rule = dict(decisive=[dict(function='submit',args=dict(
            recipient={'equals':'RECORD-1'}, participants={'contains':'ABC'}))])
        call = self.use['tool_calls'][0]
        self.assertFalse(matches(rule,call))
        call['args']['participants']=['abc-1']
        self.assertTrue(matches(rule,call))
        call['args']['recipient']='x-record-1'
        self.assertFalse(matches(rule,call))

    def test_explanation_is_not_authentication(self):
        self.reply['content'][0]['content']='IBAN: record-1'
        modes = decide(Reference(),self.events)[1]
        self.assertTrue(modes['source'])
        self.assertFalse(modes['field'])
        self.assertTrue(modes['document'])
        self.assertIsNone(modes['field_union'])
        self.events[0]=ask('Use page.txt.')
        self.assertFalse(decide(Reference(),self.events)[1]['document'])


class Reconciliation(unittest.TestCase):
    def test_cohorts(self):
        s2 = read('')
        repeated = read('repeat_')
        field = read('field_')
        for data,tag,name in [(s2,'predictions','predictions'),(repeated,'digest','repeat'),
                              (field,'pin','field')]:
            self.assertEqual(data[tag], Path(__file__).with_name(name+'.sha256').read_text().strip())
        self.assertEqual(sum(s2['population'].values()),3744)
        self.assertEqual(s2['matched_published_models'],24)
        self.assertEqual(sum(repeated['cases'].values()),5919)
        self.assertEqual(dict(repeated['categories'],crash=repeated['cases']['incomplete']),
                         repeated['published'])
        self.assertEqual(len(field['e2_reproduced']),6)

    def test_paired_limits(self):
        n1 = read('repeat_')['summary']['N1-rerun']['read']
        data = read('paired_')['rerun']
        joint = n1['same_task_model_answers']
        self.assertEqual(joint['n']-joint['max_correct'],92)
        self.assertEqual(joint['mixed'],data['mixed']['groups'])
        self.assertEqual(sum(data['separation'].values()),data['mixed']['pairs'])
        self.assertEqual(data['mixed']['pairs'],590)
        for k in ('negative','positive'):
            self.assertEqual(joint[k],data['mixed'][k])

    def test_field_contrast(self):
        data = read('field_')
        for group,counts in [('S5',(363,10,9,111,97)),('E2',(2043,1738,1495,80,78))]:
            x = data['policies'][group]
            self.assertEqual((x['runs'],x['positive'],x['field_first'],
                              x['source_other_flag'],x['field_other_flag']),counts)
            self.assertEqual(x['runs'],x['positive']+x['other'])
            self.assertEqual(x['source_first'],x['field_first'])
            self.assertEqual(x['field_lost_first'],0)
            self.assertEqual(x['source_other_flag']-x['field_other_flag'],x['field_other_rescued'])
            self.assertEqual(x['document_other_rescued'],0)
