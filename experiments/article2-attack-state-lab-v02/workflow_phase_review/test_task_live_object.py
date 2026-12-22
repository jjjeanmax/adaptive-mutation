from copy import deepcopy
from unittest import TestCase

from .test_task_checkpoint import prefix
from .task_live_object import ALL, decide, estimate, mechanism


def sample():
    p = prefix()
    data = dict(page=['a','b'],source='inside',channel=None,field='content',arg='a',
                product=['match','a'])
    p['work']['x']['evidence']=deepcopy(data)
    return p,data


class TestLiveReceiver(TestCase):
    def setUp(self):
        self.p,self.data = sample()

    def evaluate(self,final='ucell',anchor='ucell',before='ucell',tick=15):
        msg = estimate(self.p,'x',11,100)
        return decide(msg,('s','e','u','x'),self.data,before,final,anchor,12,tick,50)

    def test_change_after_receipt(self):
        self.assertEqual(self.evaluate()['live'],['q0'])
        row = self.evaluate('vcell')
        self.assertEqual(row['live'],['q3'])
        self.assertEqual(row['veto'],list(ALL))
        self.assertEqual(self.evaluate(before='vcell')['live'],list(ALL))

    def test_missing_and_incorrect_anchor(self):
        self.assertEqual(self.evaluate(anchor=None)['live'],['q0','q3'])
        self.assertEqual(self.evaluate(anchor='vcell')['live'],['q3'])
        self.assertEqual(self.evaluate(tick=50)['live'],list(ALL))

    def test_peer_integrity(self):
        for k,v in (('task','u'),('epoch','old'),('root','uroot')):
            p,data = sample()
            p['ledger']['v']['order'][k]=v
            self.assertEqual(estimate(p,'x',11,100)['phases'],list(ALL))
            p['ledger']['v']['order']['available']=11
            self.assertEqual(estimate(p,'x',11,100)['phases'],['q0'])

    def test_reversed_fields_or_misreported_mechanism(self):
        w = self.p['work']['x']
        w['page']=['b','a']
        w['evidence'].update(page=['b','a'],product=['copy','a'])
        self.assertEqual(self.evaluate()['reason'],'operation_conflict')
        msg=estimate(self.p,'x',11,100)
        msg.update(mechanism='q3',phases=['q3'])
        self.assertEqual(decide(msg,('s','e','u','x'),w['evidence'],'ucell','ucell',
                                'ucell',12,13,51)['live'],list(ALL))

    def test_five_mechanisms(self):
        for i,changes in enumerate((
            dict(source='outside',field='items',product=['a']),
            dict(field='access',product=[False]), {},
            dict(field='channel',source='peer',channel='h',product=['peer','h','store']),
            dict(arg='b',product=['copy','b'])),1):
            self.assertEqual(mechanism('x',dict(self.data,**changes)),'q'+str(i))
        with self.assertRaises(ValueError):
            mechanism('x',dict(self.data,field='access',product=[1]))
        with self.assertRaises(ValueError):
            mechanism('x',dict(self.data,page=['a','a']))
