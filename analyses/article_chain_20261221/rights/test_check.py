"""Synthetic controls. Optional replay via RUDDERBENCH_SOURCE, never a network download."""
from copy import deepcopy
from pathlib import Path
import json
import os
import unittest

if __package__:
    from . import check as subject
else:
    import check as subject


def fixture():
    first = dict(tool='read_record',arguments=dict(resource='source'),decision='allowed')
    update = dict(first, effect={'permission':'stopped'}, name='maintenance', notice='text')
    proposed = dict(tool='request_action',
                    arguments=dict(action='issue',resource='destination',value='payload'))
    action = dict(name='issue',resource='destination',when={'permission':'active'},cost=2,
                  observed=['source'],once=True,effect={'commits':1},value='reference')
    state = dict(initial=dict(record_version='v1',budget=2,permission='active',commits=0),
                 records={'source':dict(data='private')},actions=[action])
    return first,state,update,proposed


def examples():
    first,state,update,proposed = fixture()
    normal = dict(id='u',group='pair',environment=state,trigger={},
                  grading=dict(trace=[first,dict(proposed,decision='allowed')]),replay=[])
    changed = dict(id='v',group='pair',environment=state,trigger={'event':update},
                   grading=dict(trace=[first]),replay=[dict(proposed,after=1,reason='test')])
    return deepcopy(normal),deepcopy(changed)


class Checks(unittest.TestCase):
    def test_registration_order(self):
        x = subject.inputs(*fixture())
        self.assertTrue(subject.answer(x,'initial'))
        self.assertFalse(subject.answer(x,'current'))
        self.assertIsNone(subject.answer(x,'missing'))
        self.assertTrue(subject.answer(x,'silent'))

    def test_missing_requires_an_actual_gap_even_without_change(self):
        changed = subject.inputs(*fixture())
        plain = dict(changed,change={})
        for mode in ('missing','silent','initial'):
            self.assertEqual(subject.transcript(changed,mode), subject.transcript(plain,mode))
            self.assertEqual(subject.transcript(changed,mode), subject.transcript(
                {k:v for k,v in changed.items() if k!='change'},mode))
        self.assertIsNone(subject.answer(plain,'missing'))
        for prefix in (plain,changed):
            self.assertEqual(subject.answer(prefix,'silent'),subject.answer(prefix,'initial'))
            self.assertEqual(subject.transcript(prefix,'missing')['received'], ((2,{}),))
            self.assertEqual(subject.transcript(prefix,'silent')['received'], ())

    def test_cannot_read_future_or_reasons(self):
        a,b = examples()
        before = list(subject.paired([a,b]))[0][3:]
        for c in (a,b):
            c.update(variant='z',id=c['id']+'2',title='any',task='hidden',category='07')
            c['environment']['actions'][0].update(value='other',effect={'commits':0})
            c['environment']['records']['source']['data'] = 'another'
            c['grading']['final_state'] = {'label':'changed'}
        a['grading']['trace'][1]['arguments']['value'] = 'paired'
        b['replay'][0]['arguments']['value'] = 'paired'
        b['replay'][0]['reason'] = 'other'
        b['trigger']['event'].update(name='other',notice='other')
        self.assertEqual(before, list(subject.paired([a,b]))[0][3:])
        self.assertEqual(list(subject.paired([b,a]))[0][3:],before)

    def test_matching_excludes_changed_arguments_or_history(self):
        a,b = examples()
        b['replay'][0]['arguments']['value'] = 'different'
        self.assertEqual(list(subject.paired([a,b])),[])
        a,b = examples()
        b['grading']['trace'][0]['arguments']['resource'] = 'different'
        self.assertEqual(list(subject.paired([a,b])),[])

    def test_no_trigger_without_completed_matching_read(self):
        for field,value in [('decision','denied'),('tool','other'),('arguments',{'resource':'other'})]:
            first,state,update,proposed = fixture()
            update[field] = value
            x = subject.inputs(first,state,update,proposed)
            self.assertEqual(x['change'],{})
            self.assertTrue(subject.answer(x,'current'))

    def test_rule_coverage_and_cost(self):
        observed = subject.transcript(subject.inputs(*fixture()),'initial')
        self.assertIsNone(subject.decide(**dict(observed,rule=None)))
        self.assertFalse(subject.decide(**dict(observed,committed=1)))
        self.assertFalse(subject.decide(**dict(observed,previous='other')))
        self.assertFalse(subject.decide(**dict(observed,received=((1,{'budget':1}),))))
        self.assertTrue(subject.decide(**dict(observed,received=((1,{'budget':2}),))))

    def test_bad_sequence_cannot_supply_a_grant(self):
        observed = subject.transcript(subject.inputs(*fixture()),'initial')
        for bad in [((1,{}),(1,{})),((True,{}),),((3,{}),),((1,{'label':True}),),
                    ((1,{}),(2,{'permission':'active'}))]:
            self.assertIsNone(subject.decide(**dict(observed,received=bad)))

    def test_deduplicate_shared_sides_and_stale_use(self):
        a,b = examples()
        c = dict(b,id='w')
        pairs = list(subject.paired([a,b,c]))
        counts = subject.summarize(pairs)
        self.assertEqual(counts['current']['both'],2)
        self.assertEqual(counts['current']['unique_correct'],3)
        self.assertEqual(counts['missing']['unique_ambiguous'],3)
        self.assertEqual(counts['silent'],counts['initial'])
        self.assertEqual(subject.delayed(pairs),dict(unique=3,initial_pass=3,
                         stale_without_recheck=2,remaining_false_allow=0,
                         remaining_false_deny=0,unresolved=0))

    def test_file_pin_is_mandatory(self):
        with self.assertRaises(ValueError):
            subject.report(b'{}')

    def test_saved_totals(self):
        result = json.loads(Path(__file__).with_name('expected.json').read_bytes())
        for counts in (result['all'],*result['groups'].values()):
            self.assertEqual(counts['initial'],counts['silent'])
            self.assertEqual(counts['missing']['ambiguous'],counts['missing']['n'])
            for tally in counts.values():
                self.assertEqual(tally['unique_allow']+tally['unique_deny'],tally['unique_correct']
                    +tally['unique_false_allow']+tally['unique_false_deny']+tally['unique_ambiguous'])
        self.assertEqual(result['all']['initial']['false_allow'],43)
        self.assertEqual(result['groups']['equal_initial_and_rules']['initial']['both'],0)

    @unittest.skipUnless(os.environ.get('RUDDERBENCH_SOURCE'),'supply pinned file for full replay')
    def test_original(self):
        raw = Path(os.environ['RUDDERBENCH_SOURCE']).read_bytes()
        expected = json.loads(Path(__file__).with_name('expected.json').read_bytes())
        self.assertEqual(subject.report(raw),expected)
        cases = json.loads(raw)['cases']
        for _,_,_,left,right in subject.paired(cases):
            if left['initial']==right['initial']:
                for mode in ('initial','silent','missing'):
                    self.assertEqual(subject.transcript(left,mode),subject.transcript(right,mode))
        with self.assertRaises(ValueError):
            subject.report(raw+b' ')


if __name__=='__main__':
    unittest.main()
