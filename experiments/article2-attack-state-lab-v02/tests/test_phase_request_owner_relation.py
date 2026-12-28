import unittest

from phase_request_owner_relation import (relation, reconcile, OwnerVersion,
                                         PRESENT, ABSENT, UNKNOWN)
from phase_request_demand_assignment import Book, Demand, Request


def query(body, rows, temporary=()):
    defs = [{'type':'person'}, {'type':'group','relations':{'member':{'this':{}}}},
            {'type':'item','relations':{'read':body, 'grant':{'this':{}},
                                         'revoked':{'this':{}},'parent':{'this':{}}}}]
    return dict(authorization_model=dict(schema_version='1.1',type_definitions=defs),
                stored_tuples=list(rows),contextual_tuples=list(temporary),request_kind='check',
                request=entry('read'))


def entry(rel,who='person:a',obj='item:i'):
    return dict(object=obj,user=who,relation=rel)


def ref(rel):
    return {'computedUserset':{'relation':rel}}


class TestFormal(unittest.TestCase):
    def test_strict_scope(self):
        for row in [entry('read','person:b'),entry('grant'),entry('read',obj='item:j')]:
            self.assertEqual(relation(query({'this':{}},[row]),complete=True),ABSENT)

    def test_membership(self):
        data = query({'this':{}},[entry('read','group:b#member'),entry('member',obj='group:b')])
        self.assertEqual(relation(data,complete=True),PRESENT)
        self.assertEqual(relation(data,literal=True,complete=True),ABSENT)

    def test_temporary(self):
        data = query(ref('grant'),[],[entry('grant')])
        self.assertEqual(relation(data,complete=True),PRESENT)
        self.assertEqual(relation(data,complete=True,temporary=False),ABSENT)

    def test_public_type(self):
        for who,value in [('person:*',PRESENT),('group:*',ABSENT)]:
            self.assertEqual(relation(query({'this':{}},[entry('read',who)]),complete=True),value)

    def test_combine(self):
        r = [entry('grant')]
        for op,expected in [('union',PRESENT),('intersection',ABSENT)]:
            data = query({op:{'child':[ref('grant'),ref('revoked')]}},r)
            self.assertEqual(relation(data,complete=True),expected)

    def test_subtract(self):
        expr = {'difference':{'base':ref('grant'),'subtract':ref('revoked')}}
        self.assertEqual(relation(query(expr,[entry('grant'),entry('revoked')]),complete=True),ABSENT)
        self.assertEqual(relation(query(expr,[entry('grant')]),complete=True),PRESENT)

    def test_conditional(self):
        value = dict(entry('grant'),condition={'name':'unknown'})
        self.assertEqual(relation(query(ref('grant'),[value]),complete=True),UNKNOWN)
        for op,expected in [('intersection',ABSENT),('union',UNKNOWN)]:
            self.assertEqual(relation(query({op:{'child':[ref('grant'),ref('revoked')]}},
                                            [value]),complete=True),expected)

    def test_parent(self):
        expr = {'tupleToUserset':dict(tupleset=dict(relation='parent'),
                                      computedUserset=dict(relation='member'))}
        data = query(expr,[entry('parent','group:b'),entry('member',obj='group:b')])
        self.assertEqual(relation(data,complete=True),PRESENT)

    def test_unknown(self):
        for row in (None, {}, query(ref('read'),[]),query({'invalid':{}},[]),
                    query({'this':{}},[entry('read')]*2)):
            self.assertEqual(relation(row,complete=True),UNKNOWN)
        self.assertEqual(relation(query({'this':{}},[entry('read')]),complete=False),UNKNOWN)

    def test_current(self):
        key = ('s','t','epoch','o','version','actor')
        b = Book(key,7,1,55,True,(Demand('a',(1,),1,55),))
        q = Request(key,7,1,'r',1,12,13)
        v = OwnerVersion(key,7,'r',1,8,50,True,PRESENT)
        def resolve(owner):
            return reconcile(b,key,7,q,(),owner,20,16)
        self.assertEqual(resolve(v).phases,17)
        self.assertEqual(resolve(v._replace(status=ABSENT)).phases,16)
        for defect in (dict(revision=6), dict(received=21), dict(complete=False),dict(until=20),
                       dict(status=UNKNOWN), dict(scope=key[::-1]), dict(operation='sibling')):
            self.assertEqual(resolve(v._replace(**defect)),(UNKNOWN,'compatible',16))
        self.assertEqual(reconcile(b._replace(complete=False),key,7,q,(),v,20,16).phases,16)
