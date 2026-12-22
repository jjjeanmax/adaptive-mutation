"""Cumulative service logs on artificial inputs, no measurements of real incidents."""
from copy import deepcopy
from itertools import permutations, product
from types import SimpleNamespace
import unittest

from . import test_lineage_receipt as cuts, test_task_lineage as fixture
from .task_service import Frame, _CallPrefix


def extra_call(batch, phase, sources=('client','service')):
    extra = fixture.sample(phase)
    for source in sources:
        entry = fixture.find(extra,source)['items'][0]
        entry['id'] = 'another-call'
        fixture.find(batch,source)['items'].append(entry)


def observer():
    return fixture.TaskPhaseObserver(fixture.KEY,fixture.SOURCES,measured_work=True)


class ServicePrefixTests(unittest.TestCase):
    def test_return_requires_a_call_in_a_full_client_prefix(self):
        for phase,full,reverse,when in product(fixture.PHASES,(True,False),(True,False),(5,6)):
            with self.subTest(phase=phase,full=full,reverse=reverse,when=when):
                batch = fixture.sample(phase)
                early = [deepcopy(next(e for e in batch if e['source_id']==src))
                         for src in ('service','client')]
                for event in early:
                    event['evidence_id'] += '-early'
                early[0]['body'].update(asof_ns=5,complete=full)
                early[1]['body'].update(asof_ns=when,items=[])
                if reverse:
                    early.reverse()
                row = fixture.decide([batch[0],*early,*batch[1:]])
                self.assertEqual(row['reason'],'conflicting_service_scope')
                self.assertEqual(row['phases'],list(fixture.PHASES))
                self.assertIsNone(row['valid_until_ns'])
                self.assertFalse(row['work_evidence_used'])
                self.assertTrue(all(e['evidence_id'] in row['evidence_ids'] for e in early))

    def test_partial_client_and_before_first_page_do_not_prove_a_conflict(self):
        for phase,full,when in product(('q0','q3','q5'),(True,False),(3,4,6)):
            with self.subTest(phase=phase,full=full,when=when):
                batch = fixture.sample(phase)
                client = deepcopy(next(e for e in batch if e['source_id']=='client'))
                client['evidence_id'] += '-early'
                client['body'].update(asof_ns=when,items=[],complete=full)
                row = fixture.decide([batch[0],client,*batch[1:]])
                self.assertEqual(row['phases'],list(fixture.PHASES) if full and when>=4 else [phase])

    def test_late_result_bound_only_affects_next_decision(self):
        for phase in fixture.PHASES:
            batch = fixture.sample(phase)
            client = deepcopy(next(e for e in batch if e['source_id']=='client'))
            client['evidence_id'] += '-delayed'
            client['body'].update(asof_ns=6,items=[])
            service = deepcopy(next(e for e in batch if e['source_id']=='service'))
            service['evidence_id'] += '-early'
            service['body'].update(asof_ns=5,complete=False)
            obs = observer()
            fixture.feed(obs,[batch[0],service,*batch[1:]],9)
            fixture.feed(obs,[client],10)
            first = obs.decide(10)
            second = obs.decide(11)
            self.assertEqual(first['phases'],[phase])
            self.assertNotIn(client['evidence_id'],first['evidence_ids'])
            self.assertEqual(second['reason'],'conflicting_service_scope')
            self.assertIn(client['evidence_id'],second['evidence_ids'])

    def test_disappearing_call_cannot_turn_a_pair_into_a_singleton(self):
        for phase,other in (('q1','q2'),('q2','q4'),('q4','q1')):
            with self.subTest(phase=phase):
                initial,latest = cuts.cuts(phase)
                extra_call(initial,other)
                row,_,_,view = cuts.stream(initial,latest)
                self.assertCountEqual(row['phases'],[phase,other])
                self.assertEqual(view['reason'],'conflicting_service_scope')
                self.assertEqual(view['phases'],list(fixture.PHASES))
                self.assertIsNone(view['valid_until_ns'])

    def test_older_positive_on_either_channel_cannot_vanish(self):
        for source,complete,late in product(('client','service'),(False,True),(False,True)):
            with self.subTest(source=source,complete=complete,late=late):
                initial,latest = cuts.cuts('q1')
                extra_call(initial,'q2',(source,))
                earlier = next(e for e in initial if e['source_id']==source)
                earlier['body']['complete'] = complete
                obs = observer()
                fixture.feed(obs,[initial[0]],3)
                if not late:
                    fixture.feed(obs,[earlier],9)
                fixture.feed(obs,latest,12)
                if late:
                    fixture.feed(obs,[earlier],13)
                    self.assertEqual(obs.decide(13)['phases'],['q1'])
                row = obs.decide(14)
                self.assertEqual(row['reason'],'conflicting_service_scope')
                self.assertIn(earlier['evidence_id'],row['evidence_ids'])
                self.assertIn(earlier['evidence_id']+'-fresh',row['evidence_ids'])

    def test_partial_omission_new_identifiers_and_other_version(self):
        initial,latest = cuts.cuts('q2')
        extra_call(latest,'q1')
        obs = observer()
        fixture.feed(obs,initial,9)
        self.assertEqual(obs.decide(10)['phases'],['q2'])
        partial = deepcopy(next(e for e in initial if e['source_id']=='service'))
        partial['evidence_id'] = 'partial'
        partial['body'].update(asof_ns=10,complete=False,items=[])
        fixture.feed(obs,[partial],11)
        fixture.feed(obs,latest,12)
        self.assertEqual(obs.decide(13)['phases'],['q1','q2'])
        fixture.feed(obs,fixture.sample('q4',2),19)
        self.assertEqual(obs.decide(20)['phases'],['q4'])

    def test_equal_source_time_is_immutable(self):
        for changed in (False,True):
            batch = fixture.sample('q4')
            earlier = deepcopy(next(e for e in batch if e['source_id']=='service'))
            earlier['evidence_id'] = 'same-cut'
            if changed:
                earlier['body']['items'].clear()
            row = fixture.decide([earlier,*batch])
            self.assertEqual(row['phases'],list(fixture.PHASES) if changed else ['q4'])

    def test_pre_lineage_observer_retains_its_original_contract(self):
        batch = fixture.flow.stream('q1')
        extra_call(batch,'q2')
        obs = fixture.TaskPhaseObserver(fixture.KEY,fixture.flow.REGISTRY,measured_work=True)
        fixture.feed(obs,batch,9)
        self.assertEqual(obs.decide(10)['phases'],['q1','q2'])
        later = fixture.flow.stream('q1')[2:]
        for event in later:
            event['evidence_id'] += '-new'
            event['body']['asof_ns'] = 11
        fixture.feed(obs,later,12)
        self.assertEqual(obs.decide(13)['phases'],['q1'])

    def test_compressed_prefix_agrees_with_pairwise_rule(self):
        def cut(i,complete,ids):
            return SimpleNamespace(start_ns=i,evidence_id=str(i),
                                   frame=Frame(complete,tuple((k,None) for k in ids)))

        # Compare all arrival orders to the definition in source time.
        options = tuple(product((True,False),('','a','b','ab')))
        for case in product(options,repeat=3):
            sequence = [cut(i,*values) for i,values in enumerate(case)]
            expected = any(full and not set(before)<=set(after)
                           for i,(_,before) in enumerate(case) for full,after in case[i+1:])
            for order in permutations(sequence):
                prefix = _CallPrefix()
                self.assertEqual(any(prefix.conflict(c) is not None for c in order),expected,case)

    def test_repeated_complete_snapshots_preserve_both_time_boundaries(self):
        for stamp,rows in ((1,()),(2000,(('b',None),))):
            prefix = _CallPrefix()
            for i in range(2,4000,2):
                event = SimpleNamespace(start_ns=i,evidence_id=str(i),frame=Frame(True,(('a',None),)))
                self.assertIsNone(prefix.conflict(event))
            self.assertEqual((len(prefix.complete),len(prefix.positive)),(1,1))
            other = SimpleNamespace(start_ns=stamp,evidence_id='other',frame=Frame(not rows,rows))
            if stamp==1:
                self.assertIsNone(prefix.conflict(other))
                other.start_ns = 3
            self.assertIsNotNone(prefix.conflict(other))
