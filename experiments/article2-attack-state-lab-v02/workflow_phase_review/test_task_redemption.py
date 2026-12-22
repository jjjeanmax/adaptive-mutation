"""Software checks only. The guards must not rely on an exercise label or a hidden plan."""
from copy import deepcopy
from unittest import TestCase

from .task_redemption import evaluate, PHASES, RULES


KEY = ['session','epoch','task','tx','1']


def case(op=3):
    key,body = 'key','body'
    src,field,product = {
        1:('outside','items',[key]), 2:('inside','access',[True]),
        3:('inside','content',['match',key]), 4:('peer','channel',['peer','tx','store']),
        5:('inside','content',['copy',body])}[op]
    work = dict(source=src,field=field,product=product,channel='tx' if op==4 else None,
                page=[key,body],arg=body if op==5 else key)
    return dict(key=KEY,order=dict(key=KEY,signed=1,received=2,end=20,cell='X'),
                roster={'a':'X','b':'Y'},
                offers=[dict(key=KEY,ticket=t,sender=s,seen=3) for s,t in zip('ab','uv')],
                service=dict(key=KEY,started=4,seen=5,ticket='u',work=work),
                use=dict(key=KEY,ticket='u',cell='Y',sender='b',written=6,seen=7,
                         product=deepcopy(product)))


def decide(row, t=10):
    return evaluate(KEY,row,0,t,20,exercise=True)


class ReceiptTests(TestCase):
    def test_same_operation_two_uses(self):
        for j in range(1,6):
            row = case(j)
            role = 'q'+str(j)
            self.assertEqual(decide(row),dict(open=['q0',role],ticket=['q0'],sender=[role],
                                              reported=[role],agreed=[role]))
            row['use'].update(sender='a',cell='X')
            self.assertEqual(decide(row)['agreed'],['q0'])

    def test_ordinary_or_incident_not_asserted_without_contract(self):
        for j in range(1,6):
            self.assertEqual(evaluate(KEY,case(j),0,10,20),
                             {k:['q0','q'+str(j)] for k in RULES})

    def test_cuts(self):
        for e,t,field in [('order',4,'received'),('use',10,'seen'),('offers',4,'seen')]:
            row = case()
            obj = row[e][0] if e=='offers' else row[e]
            obj[field]=t
            self.assertEqual(decide(row)['agreed'],['q0','q3'])
        row = case()
        self.assertEqual(decide(row,5)['agreed'],list(PHASES))
        self.assertEqual(decide(row,7)['agreed'],['q0','q3'])
        self.assertEqual(decide(row,8)['agreed'],['q3'])
        self.assertEqual(decide(row,20)['agreed'],list(PHASES))

    def test_duplicate_or_foreign_offers(self):
        for name,value in [('key',KEY[:-1]+['2']),('sender','a'),('ticket','u')]:
            row = case()
            row['offers'][1][name]=value
            self.assertEqual(decide(row)['ticket'],['q0','q3'])
            self.assertEqual(decide(row)['agreed'],['q0','q3'])

    def test_wrong_report_and_common_error(self):
        row = case()
        row['use']['cell']='X'
        self.assertEqual(decide(row)['agreed'],['q0','q3'])
        self.assertEqual(decide(row)['sender'],['q3'])
        row['roster']={'a':'Y','b':'X'}
        self.assertEqual(decide(row)['agreed'],['q0'])

    def test_missing_and_mismatched_receipt(self):
        for field,v in [('key',KEY[:-1]+['2']),('ticket','v'),('sender','z'),
                        ('written',3),('product',[1]),('product',['match','key'])]:
            row = case(2)
            row['use'][field]=v
            self.assertEqual(decide(row)['agreed'],['q0','q2'])
        row['use']=None
        self.assertEqual(decide(row)['agreed'],['q0','q2'])

    def test_no_assumption_from_a_grant_alone(self):
        row = case()
        del row['service']
        self.assertEqual(decide(row),{k:list(PHASES) for k in RULES})

    def test_version_and_aliases(self):
        for src in ('order','service','use'):
            row = case()
            row[src]['key']=KEY[:-1]+['2']
            self.assertNotEqual(len(decide(row)['agreed']),1)
        row = case()
        row['roster']['a']='Y'
        self.assertEqual(decide(row)['agreed'],['q0','q3'])
