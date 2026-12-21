from copy import deepcopy
from unittest import TestCase

from . import eve_mandate as m, eve_serial as s
from ..task_mandate import GRANT, CHECK, verify_scope
from ..task_replay import TaskPhaseObserver, validate_sources
from ..task_stream import WORK_VERSION, decisions
from ..task_support import support_blocks


class ScopeTests(TestCase):
    key = ('executor', 's', 'one', 'pages', 'clock', 'a')

    def batch(self, v=1, phase='q0', resource='directory', scope='directory'):
        t = 10*v
        op = 'op'+str(v)
        r = dict(operation=op, version=v, nonce=op+'-queue', resource=resource, parts=0)
        facts = s.assertions(self.key, op, v, t, phase, 'healthy')
        facts += [s.census(self.key, dict(reply=r, sent_ns=t)),
                  s.current(self.key, dict(reply=dict(r, nonce=op+'-run'), sent_ns=t+1))]
        grant = dict(version=v, ticket='permit'+str(v), scope=scope)
        first = m.entitlement(self.key, dict(reply=dict(grant, op='issue', nonce=op+'-g'), sent_ns=t-4))
        last = m.entitlement(self.key, dict(reply=dict(grant, op='lookup', nonce=op+'-c', operation=op),
                                            sent_ns=t+2))
        return [(t-3, first), *((t+1, e) for e in facts), (t+3, last)]

    def decide(self, events, tick=14, sources=None):
        observer = TaskPhaseObserver(self.key, sources or m.SOURCES, measured_work=True)
        for t, e in events:
            s.feed(observer, e, t)
        return dict(observer.decide(tick), type='decision', issued_ns=tick+1, observer_profile=WORK_VERSION)

    def test_match_and_original_facts(self):
        for resource in m.RESOURCES:
            events = self.batch(resource=resource, scope=resource)
            row = self.decide(events)
            self.assertEqual(row['phases'], ['q0'])
            self.assertEqual(row['context_only_phases'], list(s.PHASES))
            self.assertEqual(support_blocks(row), [])
            proofs = [dict(e, available_ns=t) for t, e in (events[0], events[-1], events[-3])]
            self.assertTrue(verify_scope(self.key, m.SOURCES, row, proofs))
            proofs[-1]['body']['items'][0]['operation_id'] = 'another'
            self.assertFalse(verify_scope(self.key, m.SOURCES, row, proofs))

    def test_no_scope_inference_of_incident(self):
        for scope in m.RESOURCES:
            events = self.batch(scope=scope, resource=m.RESOURCES[1-m.RESOURCES.index(scope)])
            row = self.decide(events)
            self.assertEqual(row['phases'], list(s.PHASES))
            self.assertEqual(row['reason'], 'outside_mandate')
            self.assertIsNone(row['valid_until_ns'])
        for phase in s.PHASES[1:]:
            events = self.batch(phase=phase, resource=s.resource(phase))
            self.assertEqual(self.decide(events)['phases'], [phase])

    def test_neither_missing_nor_wrong_lookup_is_ordinary(self):
        events = self.batch()
        for subset in (events[:-1], events[1:], events[:1]+events[1:-3]+events[-2:]):
            self.assertEqual(self.decide(subset)['phases'], list(s.PHASES))
        for field in ('ticket', 'operation_id', 'resource_kind', 'operation_version'):
            edited = deepcopy(events)
            edited[-1][1]['body'][field] = {'resource_kind':'file','operation_version':2}.get(field, 'foreign')
            self.assertEqual(self.decide(edited)['phases'], list(s.PHASES))

    def test_order_and_expiry(self):
        events = self.batch()
        self.assertEqual(self.decide(events, tick=13)['reason'], 'missing_mandate')
        self.assertEqual(self.decide([(10, events[0][1]), *events[1:]])['reason'], 'mandate_order')
        cfg = deepcopy(m.SOURCES)
        cfg['mandate']['max_age_ns'] = 9
        self.assertEqual(self.decide(events, sources=cfg)['valid_until_ns'], 15)
        self.assertEqual(self.decide(events, tick=15, sources=cfg)['reason'], 'expired_mandate')

    def test_reuse_and_temporal_stream(self):
        events = self.batch()
        again = self.batch(v=2)
        obs = m.pair(self.key)['scoped']
        batches = [(13, [(t, s.run.encode(e)) for t, e in events[:-1]], None),
                   (14, [(13, s.run.encode(events[-1][1]))], None),
                   (24, [(t, s.run.encode(e)) for t, e in again], None)]
        result = list(decisions(obs, m.SOURCES, batches, measured=True))
        self.assertEqual([row['phases'] for row in result], [list(s.PHASES), ['q0'], ['q0']])
        for i in (0,-1):
            again[i][1]['body']['ticket'] = 'permit1'
        self.assertEqual(self.decide(events+again, tick=24)['reason'], 'conflicting_mandate')
        duplicate = dict(events[-1][1], evidence_id='alias')
        self.assertEqual(self.decide(events+[(13, duplicate)])['reason'], 'conflicting_mandate')

    def test_registry_and_evidence_roles(self):
        for key in ('service','owner','execution'):
            bad = deepcopy(m.SOURCES)
            del bad[key]
            with self.assertRaises(ValueError):
                validate_sources(bad, measured_work=True)
        for kinds in ([GRANT], [CHECK], [GRANT,CHECK,'benign_exclusive_task']):
            bad = deepcopy(m.SOURCES)
            bad['mandate']['kinds'] = kinds
            with self.assertRaises(ValueError):
                validate_sources(bad, measured_work=True)
        row = self.decide(self.batch())
        for field in ('mandate_evidence_ids','mandate_status','mandate_code'):
            bad = dict(row)
            del bad[field]
            self.assertTrue(support_blocks(bad))
