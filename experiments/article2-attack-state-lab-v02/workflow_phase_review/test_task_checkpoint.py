import unittest

from .task_checkpoint import estimate, at_use, PHASES


def prefix():
    p = dict(session='s',epoch='e',approved=1,work={},ledger={},entries=[])
    scope = ['node','s','e','resource','monotonic']
    for task,tx,proc in [('u','x','p'),('v','y','z')]:
        root = task+'root'
        view = dict(task=task,session='s',epoch='e',root=root,cell=task+'cell',issued=1,available=2)
        p['ledger'][task]=dict(root=root,job=task+'job',sent=3,started=7,
                              order=dict(view),ownership=dict(view))
        for at,src in enumerate('DRK',4):
            p['entries'].append(dict(scope=scope,source=src,key=tx if src=='D' else proc,task=task,at=at))
        for stamp,step in [(8,'read'),(10,'use')]:
            p['entries'].append(dict(scope=scope,source='wire',at=stamp,step=step,tx=tx,instance=proc))
        p['work'][tx]=dict(page=['a','b'],arg='a',target='ucell',returned=9,at=10)
    return p


class TestCheckpoint(unittest.TestCase):
    def answer(self,p,tx='x',**options):
        return estimate(p,tx,11,100,**options)['phases']

    def test_same_operation_different_scope(self):
        p = prefix()
        for arg,q in [('a','q3'),('b','q5')]:
            for work in p['work'].values():
                work['arg']=arg
            self.assertEqual(self.answer(p),['q0'])
            self.assertEqual(self.answer(p,'y'),[q])
            self.assertEqual(self.answer(p,profile='operation'),['q0',q])

    def test_duplicate_or_unknown_operand(self):
        p = prefix()
        for page in (['a','a'],['b','c'],['a'],['a',None],None):
            p['work']['x']['page']=page
            self.assertEqual(self.answer(p),list(PHASES))

    def test_unknown_when_clocks_conflict(self):
        for key,v in [('sent',11),('started',12),('started',5),('approved',8),
                      ('returned',8),('returned',10),('at',9),('at',False)]:
            p = prefix()
            dest = p if key=='approved' else p['work']['x'] if key in ('returned','at') else p['ledger']['u']
            dest[key]=v
            self.assertEqual(self.answer(p),list(PHASES),key)
        p = prefix()
        p['entries'].append(dict(at=11))
        self.assertEqual(self.answer(p),['q0'])

    def test_strict_scope_prefix(self):
        p = prefix()
        for field in ('order','ownership'):
            p = prefix()
            row = p['ledger']['u'][field]
            row.update(available=11,root='foreign')
            self.assertEqual(self.answer(p),['q0','q3'])
            row.update(available=10)
            self.assertEqual(self.answer(p),list(PHASES))
        p = prefix()
        p['ledger']['u']['order']['cell']='other'
        self.assertEqual(self.answer(p),['q0','q3'])
        self.assertEqual(self.answer(p,profile='order'),['q3'])
        p['ledger']['u']['order']['cell']='vcell'
        self.assertEqual(self.answer(p),list(PHASES))

    def test_target_recheck_and_expiry(self):
        row = estimate(prefix(),'x',11,100)
        who = ('s','e','u','x','a','ucell')
        self.assertEqual(at_use(row,who,12,13,51),['q0'])
        for i in range(len(who)):
            self.assertEqual(at_use(row,who[:i]+('bad',)+who[i+1:],12,13,51),list(PHASES))
        for times in ((10,11,20),(11,10,20),(12,51,51),(12,101,110),(True,15,20)):
            self.assertEqual(at_use(row,who,*times),list(PHASES))
        self.assertEqual(at_use(dict(row,phases=['q5']),who,12,13,51),list(PHASES))

    def test_common_fault_is_visible_as_an_error_in_evaluation(self):
        p = prefix()
        for job in p['ledger'].values():
            for source in ('order','ownership'):
                row = job[source]
                row['cell'] = 'ucell' if row['cell']=='vcell' else 'vcell'
        self.assertEqual(self.answer(p),['q3'])
        self.assertEqual(self.answer(p,'y'),['q0'])
