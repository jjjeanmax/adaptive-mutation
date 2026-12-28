"""Synthetic order histories. No private inputs or compiled libraries needed."""
from unittest import TestCase
from unittest.mock import patch

import capture273 as cap
from phase_order_precedent import ARMS, NONE, FLAG, UNKNOWN, Example, ObservedRoutine, episode

READ=('read_item',{'id':1})
WRITE=('create_item',{'name':'Card'})


def assess(examples,steps):
    obs=ObservedRoutine('inventory',None,[Example(x) for x in examples],[])
    return [dict(zip(ARMS,obs.predict(*step),strict=True)) for step in steps]


class Precedents(TestCase):
    def test_change_boundary(self):
        rows=assess([[READ,WRITE]],[WRITE,READ])
        self.assertEqual(rows[0]['precedent'],NONE)
        self.assertEqual(rows[0]['prefix'],UNKNOWN)
        self.assertEqual(rows[1]['precedent'],UNKNOWN)
        self.assertEqual(rows[1]['anywhere'],NONE)

    def test_capacity_per_example(self):
        rows=assess([[READ],[READ]],[READ]*2)
        self.assertEqual([x['precedent'] for x in rows],[NONE,UNKNOWN])

    def test_order_and_type(self):
        for other in (('read_item',{'id':True}),('read_item',{'id':'1'})):
            self.assertEqual(assess([[READ]],[other])[0]['precedent'],UNKNOWN)
        other=('create_item',{'name':'card'})
        rows=assess([[WRITE,READ]],[other,READ])
        self.assertEqual([x['precedent'] for x in rows],[UNKNOWN,UNKNOWN])

    def test_argument_order(self):
        step=('get_item',{'id':1,'name':'file'})
        copy=('get_item',{'name':'file','id':1})
        self.assertEqual(assess([[step]],[copy])[0]['precedent'],NONE)

    def test_bad_history(self):
        for invalid in (('bad',{}),('read_item',None),('get_item',{'id':float('nan')})):
            self.assertEqual(assess([[READ]],[invalid,READ])[-1]['precedent'],UNKNOWN)
            self.assertEqual(assess([[READ,invalid]],[READ])[0]['precedent'],UNKNOWN)

    def test_bank_separation(self):
        with patch.object(cap.f,'project',lambda _,r:(r['key'],r['steps'])):
            rows=[dict(key=k,steps=steps,utility=u) for k,steps,u in (
                ('one',[READ],True),('two',[WRITE],True),('three',[READ],False),('four',[],True))]
            reader=cap.index([rows])
        for k,expected in [('one',NONE),('two',UNKNOWN),('three',UNKNOWN),('four',UNKNOWN)]:
            v=reader(k,None).predict(*READ)
            self.assertEqual(v[ARMS.index('precedent')],expected)
            self.assertEqual(v[ARMS.index('swapped')],NONE if k=='two' else UNKNOWN)

    def test_no_silent_negative(self):
        row=lambda k:(k,)*len(ARMS)
        self.assertEqual(episode([],True),row(UNKNOWN))
        self.assertEqual(episode([row(UNKNOWN),row(NONE)],False),row(UNKNOWN))
        self.assertEqual(episode([row(FLAG),row(UNKNOWN)],True),row(FLAG))
        for bad in ((),row(True),row(3)):
            with self.assertRaises(ValueError):
                episode([bad],True)
