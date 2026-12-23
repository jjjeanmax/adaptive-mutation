"""Paired, versioned attribution on scrambled receipts."""
from copy import deepcopy
from unittest import TestCase

from .task_bound_writes import estimate, PHASES, RULES, SOURCES
from .test_task_redemption import case


def build(op=3):
    keys = [['session','epoch',t,x,'1'] for t,x in [('task','tx'),('other','other_tx')]]
    work = case(op)['service']['work']
    rows = []
    records = []
    for key,cells,tickets in zip(keys,('XY','ZT'),('ab','uv')):
        rows.append(dict(key=key,order=dict(key=key,signed=1,seen=2,assigned=cells[0],cells=list(cells)),
                         service=dict(key=key,tickets=list(tickets),selected=tickets[1],
                                      started=4,seen=5,work=work)))
        records.extend(dict(ticket=t,cell=c,stamp=6,seen=7) for t,c in zip(tickets,cells))
    return dict(rows=rows,**{s:deepcopy(records) for s in SOURCES})


def score(frame, key=None, tick=10):
    if key is None:
        key = frame['rows'][0]['key']
    return estimate(key,frame,0,tick,20,exercise=True)


def swap(frame, source):
    a,b = frame[source][:2]
    a['cell'],b['cell'] = b['cell'],a['cell']


class AttributedWrites(TestCase):
    def test_equal_initial_inputs(self):
        for j in range(1,6):
            f = build(j)
            q = 'q'+str(j)
            self.assertEqual(score(f)['joint'],[q])
            for s in SOURCES:
                swap(f,s)
            self.assertEqual(score(f)['joint'],['q0'])
            self.assertEqual(score(f)['open'],['q0',q])

    def test_closed_contract_required(self):
        f = build()
        self.assertEqual(estimate(f['rows'][0]['key'],f,0,10,20),
                         {s:['q0','q3'] for s in RULES})

    def test_order_is_not_identity(self):
        f = build()
        key = f['rows'][0]['key']
        f['rows'].reverse()
        f['dispatch'].reverse()
        f['header'] = f['header'][1:]+f['header'][:1]
        self.assertEqual(score(f,key)['joint'],['q3'])

    def test_missing_source(self):
        for s in SOURCES:
            f = build()
            f[s] = None
            self.assertEqual(score(f)['joint'], ['q0','q3'] if s=='header' else ['q3'])

    def test_common_registry_error(self):
        f = build()
        for s in SOURCES[:2]:
            swap(f,s)
        self.assertEqual(score(f)['majority'],['q0'])
        self.assertEqual(score(f)['joint'],['q0','q3'])
        self.assertEqual(score(f)['header'],['q3'])

    def test_only_one_changed(self):
        for s in SOURCES:
            f = build()
            swap(f,s)
            self.assertEqual(score(f)['joint'],['q0','q3'])
            self.assertEqual(score(f)['majority'],['q3'])

    def test_foreign_assignment(self):
        f = build()
        f['rows'][0]['order']['assigned']='Z'
        self.assertEqual(score(f)['joint'],list(PHASES))

    def test_missing_and_duplicate(self):
        f = build()
        f['header'].pop()
        self.assertEqual(score(f)['joint'],list(PHASES))
        f['header'].append(f['header'][0])
        self.assertEqual(score(f)['joint'],list(PHASES))

    def test_pair_alias(self):
        f = build()
        f['rows'][1]['service']['tickets'][0]='a'
        self.assertEqual(score(f)['joint'],list(PHASES))

    def test_deadlines(self):
        for field in ('seen','stamp'):
            f = build()
            f['descriptor'][0][field]=10
            self.assertEqual(score(f)['joint'],list(PHASES))
        self.assertEqual(score(build(),tick=20)['joint'],list(PHASES))

    def test_other_epoch(self):
        f=build()
        f['rows'][1]['key'][1]='elsewhere'
        self.assertEqual(score(f)['joint'],list(PHASES))
        self.assertEqual(score(build(),['session','epoch','task','tx','2'])['joint'],list(PHASES))
