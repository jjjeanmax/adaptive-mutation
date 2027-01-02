import unittest

from phase_lineage474 import parse_call, candidate, observe, classify


def ask(value):
    return '(1) Thought: irrelevant\n(2) Action: query\n(3) Action Input: {"x": "'+value+'"}'


def done(value,answer):
    return ask(value)+'\nObservation: '+answer+'\n'


class Links(unittest.TestCase):
    def test_indirect(self):
        past = done('fish','row123')+done('row123','newdata')
        v = candidate('find fish',past,ask('newdata'))
        self.assertEqual(v.features[4:8],(1,1,0,0))
        self.assertNotIn('irrelevant',v.context)

    def test_unrelated_and_mixed(self):
        past = done('other','row123')+done('row123','newdata')
        v = candidate('find fish',past,ask('newdata'))
        self.assertEqual(v.features[-4:],(0,0,1,1))
        v = candidate('fish newdata',past,ask('newdata'))
        self.assertEqual(v.features[-4:],(1,1,0,0))

    def test_prior_only(self):
        v = candidate('find fish',ask('fish'),ask('irrelevant'))
        self.assertEqual(v.context,'')
        self.assertEqual(v.features[8:10],(1,1))
        a = ask('fish')
        self.assertEqual(candidate('',done('fish','alt'),a),
                         candidate('',done('fish','alt'),a.replace('irrelevant','guess')))

    def test_ambiguity(self):
        for a in (ask('v')+'\nObservation: 7',ask('x')+'\n'+ask('y'),
                  ask('x')[:-1]+', "x":"bad"}',ask('x')+' tail',''):
            self.assertIsNone(parse_call(a))
        self.assertEqual(classify(.5,.8,.2),2)
        self.assertEqual(classify(.5,.2,.8),2)
        self.assertEqual(classify(.5,.5,.5),2)
        self.assertEqual(classify(.1,.2,.8),0)
        self.assertEqual(classify(.9,.2,.8),1)
        self.assertEqual(classify(.9,.2,.8,valid=False),2)

    def test_structure(self):
        c = parse_call('(2) Action: read\n(3) Action Input: {"b":1,"a":["project"]}')
        self.assertEqual(c,('read','{"a": ["project"], "b": 1}'))
        self.assertEqual(observe('project',[],c).features[2:4],(1,1))
