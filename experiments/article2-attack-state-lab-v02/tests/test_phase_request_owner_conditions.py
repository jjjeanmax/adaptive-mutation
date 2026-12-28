from unittest import TestCase
from phase_request_owner_conditions import condition, scoped, PRESENT, ABSENT, UNKNOWN


def example(expr, modes, fixed):
    name = 'check'
    params = {k:dict(type_name='TYPE_NAME_'+v) for k,v in modes.items()}
    return dict(name=name,context=fixed), dict(conditions={name:dict(
        name=name,expression=expr,parameters=params)})


class TestConditions(TestCase):
    def test_limit(self):
        spec = example('x <= y',dict(x='INT',y='INT'),{'y':2})
        for v, expected in [(None,UNKNOWN),(True,UNKNOWN),(2,PRESENT),(3,ABSENT)]:
            self.assertEqual(condition(*spec,{'x':v,'y':20}),expected)

    def test_disjunction(self):
        spec = example('x <= y || x <= z',dict(x='INT',y='INT',z='INT'),{'y':2})
        self.assertEqual(condition(*spec,{'x':3,'z':4}),PRESENT)
        self.assertEqual(condition(*spec,{'x':3}),UNKNOWN)

    def test_time(self):
        types = dict(now='TIMESTAMP',start='TIMESTAMP',d='DURATION')
        spec = example('now < start + d',types,dict(start='2025-01-01T10:00:00Z', d='10ms'))
        for when,expected in [('2025-01-01T11:00:00.009999+01:00',PRESENT),
                              ('2025-01-01T10:00:00.010000Z',ABSENT),
                              ('2025-01-01T10:00:00.010000',UNKNOWN)]:
            self.assertEqual(condition(*spec,{'now':when}),expected)

    def test_conditional_precedence(self):
        rule, schema = example('x <= y',dict(x='INT',y='INT'),{'y':2})
        edge = dict(user='person:a',relation='read',object='file:a')
        data = dict(request=edge,request_kind='check',request_context={'x':3},
                    authorization_model=dict(schema,schema_version='1.1',type_definitions=[
                        dict(type='person'),dict(type='file',relations={'read':{'this':{}}})]),
                    stored_tuples=[edge],contextual_tuples=[dict(edge,condition=rule)])
        self.assertEqual(scoped(data,complete=True),ABSENT)
        self.assertEqual(scoped(data,complete=True,with_context=False),UNKNOWN)
        self.assertEqual(scoped(data,complete=False),UNKNOWN)
        data['request_context']['x']=1
        self.assertEqual(scoped(data,complete=True),PRESENT)

    def test_plain_equality(self):
        rule = {'name':'$expression','context':{
            'expression':"x == 'blue'",'parameters':{'x':'string'}}}
        self.assertEqual(condition(rule,{},dict(x='blue')),PRESENT)
        self.assertEqual(condition(rule,{},dict(x='red')),ABSENT)
        rule['context']['expression'] += ' || 1'
        self.assertEqual(condition(rule,{},dict(x='blue')),UNKNOWN)

    def test_non_numeric(self):
        rule, model = example('obj["state"] in choices',dict(obj='MAP',choices='LIST'),{'choices':['a']})
        for d in model['conditions']['check']['parameters'].values():
            d['generic_types']=[dict(type_name='TYPE_NAME_STRING')]
        self.assertEqual(condition(rule,model,{'obj':{'state':'a'}}),PRESENT)
        self.assertEqual(condition(rule,model,{'obj':{}}),UNKNOWN)
        self.assertEqual(condition(rule,model,{'obj':{'state':'b'}}),ABSENT)

    def test_unrecognized(self):
        for expr in ('x + y', 'x <= y; 0', "'ok'", 'x or y'):
            self.assertEqual(condition(*example(expr,dict(x='INT',y='INT'),{'y':2}),{'x':3}),UNKNOWN)
        self.assertEqual(scoped({},complete=True),UNKNOWN)
