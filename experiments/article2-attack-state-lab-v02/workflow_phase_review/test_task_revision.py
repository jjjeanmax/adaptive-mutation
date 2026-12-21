"""Causal replay checks for task inventories with explicitly named mechanism records."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from .task_replay import WORK_INPUT, replay


INCIDENT = 'incident_exclusive_task'
BENIGN = 'benign_exclusive_task'
ACCESS = 'access_attempt_recorded'
CROSS_ZONE = 'cross_zone_session_verified'
INVENTORY = 'mechanism_inventory_complete'
OPEN = ['q1', 'q2', 'q3', 'q4', 'q5']


class TaskRevisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binding = ['host', 'session', 'epoch', 'resource', 'clock']
        self.index = {}
        self.roster = [dict(binding=self.binding, task_id='a', origin_ns=0, period_ns=10, tick_count=5)]
        self.sources = {
            'context': {'kinds': [INCIDENT, BENIGN], 'max_age_ns': 100},
            'sensor': {'kinds': [ACCESS, CROSS_ZONE], 'max_age_ns': 100},
            'short_sensor': {'kinds': [ACCESS, CROSS_ZONE], 'max_age_ns': 17},
            'issuer': {'kinds': [INVENTORY], 'max_age_ns': 30},
            'other_issuer': {'kinds': [INVENTORY], 'max_age_ns': 30},
        }
        self.record('case', INCIDENT, 1, 2, source='context')

    def put(self, name, value):
        data = json.dumps(value, sort_keys=True).encode()
        (self.root / name).write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def record(self, ref, kind, asof, arrived, *, source='sensor', task='a', binding=None, **extra):
        owner = {'binding': self.binding if binding is None else binding, 'task_id': task}
        body = {**owner, 'source_id': source, 'kind': kind, 'asof_ns': asof, **extra}
        payload = ref + '.json'
        receipt = {**owner, 'profile': 'Lab02-task-observation-receipt/1', 'source_id': source,
                   'evidence_id': ref, 'available_ns': arrived, 'observation_sha256': self.put(payload, body)}
        filename = ref + '.receipt'
        self.index[ref] = {'source_id': source, 'file': filename, 'observation_file': payload,
                           'sha256': self.put(filename, receipt)}

    def inventory(self, ref, members, asof=5, arrived=6, *, source='issuer'):
        self.record(ref, INVENTORY, asof, arrived, source=source, member_ids=members)

    def rows(self, profile='Lab02-task-observer-input/2'):
        pin = self.put('observations.json', {'profile': profile, 'sources': self.sources,
                                             'roster_sha256': self.put('roster.json', self.roster),
                                             'online_evidence': self.index})
        return list(replay(self.root, pin))

    def test_inventory_waits_for_every_receipt_including_one_delivered_exactly_at_tick(self):
        self.record('access', ACCESS, 2, 3)
        self.inventory('inventory', ['access', 'cross'])
        without_cross = self.rows()
        self.assertEqual(without_cross[0]['phases'], OPEN)
        self.record('cross', CROSS_ZONE, 4, 10)
        with_cross = self.rows()
        self.assertEqual(with_cross[0], without_cross[0])
        self.assertNotIn('cross', with_cross[0]['evidence_ids'])
        self.assertEqual(with_cross[1]['phases'], ['q2', 'q4'])
        self.assertFalse(with_cross[1]['work_evidence_used'])
        self.assertIsNone(with_cross[1]['issued_ns'])

    def test_expired_member_invalidates_inventory_even_while_other_members_remain_fresh(self):
        self.record('access', ACCESS, 2, 3)
        self.record('cross', CROSS_ZONE, 3, 4, source='short_sensor')
        self.inventory('inventory', ['access', 'cross'])
        first, second, *_ = self.rows()
        self.assertEqual(first['phases'], ['q2', 'q4'])
        self.assertEqual(second['tick_ns'], 20)
        self.assertEqual(second['phases'], OPEN)

    def test_reference_to_context_to_newer_mechanism_or_to_itself_leaves_inventory_open(self):
        self.record('access', ACCESS, 2, 3)
        for invalid in ('case', 'inventory', 'later'):
            with self.subTest(member=invalid):
                if invalid == 'later':
                    self.record('later', ACCESS, 6, 7)
                self.inventory('inventory', ['access', invalid])
                self.assertEqual(self.rows()[0]['phases'], OPEN)

    def test_other_task_and_other_scope_keep_their_own_decisions(self):
        self.record('access', ACCESS, 2, 3)
        other_scope = [*self.binding[:3], 'other-resource', self.binding[4]]
        for task, binding in (('b', self.binding), ('a', other_scope)):
            with self.subTest(task=task, binding=binding):
                self.roster[1:] = [dict(self.roster[0], binding=binding, task_id=task)]
                self.record('other-case', BENIGN, 1, 2, source='context', task=task, binding=binding)
                self.record('other-access', ACCESS, 2, 3, task=task, binding=binding)
                self.inventory('inventory', ['access', 'other-access'])
                observed = {(row['task_id'], tuple(row['binding'])): row['phases']
                            for row in self.rows() if row['tick_ns'] == 10}
                self.assertEqual(observed[('a', tuple(self.binding))], OPEN)
                self.assertEqual(observed[(task, tuple(binding))], ['q0'])

    def test_new_incomplete_revision_supersedes_old_even_if_an_old_copy_arrives_late(self):
        self.record('access', ACCESS, 1, 3)
        self.inventory('old', ['access'], 3, 4)
        self.inventory('new', ['access', 'missing'], 11, 12)
        self.inventory('late-old-copy', ['access'], 4, 25)
        self.assertEqual([r['phases'] for r in self.rows()], [['q2'], OPEN, OPEN, OPEN, OPEN])

    def test_older_incomplete_inventory_arriving_late_cannot_displace_newer_complete_one(self):
        self.record('access', ACCESS, 1, 3)
        self.inventory('old', ['access', 'missing'], 4, 19)
        self.inventory('new', ['access'], 7, 8)
        self.assertEqual([r['phases'] for r in self.rows()][:3], [['q2'], ['q2'], ['q2']])

    def test_expiring_member_of_replacement_does_not_restore_still_fresh_old_inventory(self):
        self.roster[0]['period_ns'] = 5
        self.record('access', ACCESS, 2, 3)
        self.inventory('old', ['access'], 4, 5)
        self.record('cross', CROSS_ZONE, 3, 11, source='short_sensor')
        self.inventory('new', ['access', 'cross'], 11, 12)
        self.assertEqual([r['phases'] for r in self.rows()], [OPEN, ['q2'], ['q2', 'q4'], OPEN, OPEN])

    def test_unlisted_new_mechanism_invalidates_an_earlier_inventory(self):
        self.record('access', ACCESS, 2, 3)
        self.inventory('inventory', ['access'])
        self.record('new-mechanism', CROSS_ZONE, 11, 12)
        self.inventory('updated', ['access', 'new-mechanism'], 21, 22)
        self.assertEqual([r['phases'] for r in self.rows()][:3], [['q2'], OPEN, ['q2', 'q4']])

    def test_expiry_of_an_unlisted_new_mechanism_does_not_restore_stale_singleton(self):
        self.record('access', ACCESS, 2, 3)
        self.inventory('inventory', ['access'])
        self.record('new-mechanism', CROSS_ZONE, 11, 12, source='short_sensor')
        self.inventory('reviewed', ['access'], 31, 32)
        self.assertEqual([r['phases'] for r in self.rows()][:4], [['q2'], OPEN, OPEN, ['q2']])

    def test_an_expired_newer_opposite_context_cannot_resurrect_a_stale_singleton(self):
        self.sources['notice'] = {'kinds': [BENIGN, INCIDENT], 'max_age_ns': 13}
        self.record('access', ACCESS, 1, 3)
        self.inventory('list', ['access'], 4, 5)
        self.inventory('renewed', ['access'], 33, 34)
        for earlier, later, answer in ((INCIDENT, BENIGN, 'q2'), (BENIGN, INCIDENT, 'q0')):
            with self.subTest(earlier=earlier):
                self.record('case', earlier, 1, 2, source='context')
                self.record('opposite', later, 11, 12, source='notice')
                self.record('new', earlier, 31, 32, source='context')
                a, b, c, d, _ = self.rows()
                self.assertEqual((a['phases'], b['phases'], c['phases'], d['phases']),
                                 ([answer], ['q0', *OPEN], ['q0', *OPEN], [answer]))
                self.assertEqual(c['reason'], 'superseded_task_context')
                self.assertIn('opposite', c['evidence_ids'])

    def test_renewed_incident_context_does_not_reopen_previously_closed_list(self):
        self.sources['notice'] = {'kinds': [BENIGN], 'max_age_ns': 13}
        self.sources['issuer']['max_age_ns'] = 100
        self.record('access', ACCESS, 1, 3)
        self.inventory('list', ['access'], 4, 5)
        self.record('opposite', BENIGN, 11, 12, source='notice')
        self.record('new', INCIDENT, 25, 26, source='context')
        self.inventory('renewed', ['access'], 33, 34)
        a, b, c, d, _ = self.rows()
        self.assertEqual((a['phases'], b['phases'], c['phases'], d['phases']),
                         (['q2'], ['q0', *OPEN], OPEN, ['q2']))
        self.assertEqual(c['reason'], 'superseded_mechanism_inventory')

    def test_other_issuer_expiry_does_not_restore_superseded_inventory(self):
        self.sources['issuer']['max_age_ns'] = 100
        self.sources['other_issuer']['max_age_ns'] = 12
        self.record('access', ACCESS, 1, 3)
        self.inventory('first', ['access'], 4, 5)
        self.inventory('contradiction', ['missing'], 11, 12, source='other_issuer')
        self.inventory('new', ['access'], 31, 32)
        _, _, third, fourth, _ = self.rows()
        self.assertEqual(third['phases'], OPEN)
        self.assertEqual(third['reason'], 'superseded_mechanism_inventory')
        self.assertIn('contradiction', third['evidence_ids'])
        self.assertEqual(fourth['phases'], ['q2'])

    def test_expired_reconfirmation_cannot_bridge_an_intervening_benign_context(self):
        self.sources['notice'] = {'kinds': [BENIGN], 'max_age_ns': 5}
        self.sources['issuer']['max_age_ns'] = 100
        self.sources['other_issuer']['max_age_ns'] = 19
        self.record('access', ACCESS, 2, 3)
        self.inventory('old', ['access'], 4, 5)
        self.record('opposite', BENIGN, 11, 12, source='notice')
        self.record('incident-again', INCIDENT, 17, 18, source='context')
        self.inventory('short', ['access'], 21, 22, source='other_issuer')
        self.inventory('fresh', ['access'], 40, 40)
        for profile in ('Lab02-task-observer-input/2', WORK_INPUT):
            with self.subTest(profile=profile):
                rows = self.rows(profile)
                self.assertEqual([r['phases'] for r in rows], [['q2'], OPEN, ['q2'], OPEN, ['q2']])
                # The short list expires at 40. The next one arrives exactly at
                # that tick, so it cannot support a decision until the next tick.
                live, expired = rows[2:4]
                self.assertIn('opposite', expired['evidence_ids'])
                self.assertNotIn('short', expired['evidence_ids'])
                self.assertEqual(expired['reason'], 'superseded_mechanism_inventory')
                if profile == WORK_INPUT:
                    self.assertEqual(live['valid_until_ns'], 40)
                    self.assertIsNone(expired['valid_until_ns'])

    def test_expiring_agreement_cannot_erase_an_earlier_contradictory_revision(self):
        self.sources['issuer']['max_age_ns'] = 100
        self.sources['other_issuer']['max_age_ns'] = 12
        self.record('access', ACCESS, 2, 3)
        self.inventory('old', ['access'], 4, 5)
        self.inventory('agreement', ['access'], 21, 22, source='other_issuer')
        self.inventory('fresh', ['access'], 44, 45)
        # A redundant observation alone does not revoke the older valid record.
        self.assertEqual(self.rows(WORK_INPUT)[3]['phases'], ['q2'])
        for arrival in (12, 31):
            with self.subTest(arrival=arrival):
                self.inventory('different', ['missing'], 11, arrival, source='other_issuer')
                _, _, live, expired, renewed = self.rows(WORK_INPUT)
                self.assertEqual((live['phases'], expired['phases'], renewed['phases']),
                                 (['q2'], OPEN, ['q2']))
                self.assertIn('different', expired['evidence_ids'])
                self.assertNotIn('agreement', expired['evidence_ids'])
                self.assertIsNone(expired['valid_until_ns'])

    def test_conflicting_lists_from_two_issuers_do_not_authorize_narrowing(self):
        self.record('access', ACCESS, 2, 3)
        self.record('cross', CROSS_ZONE, 4, 5)
        self.inventory('first', ['access'])
        self.inventory('second', ['cross'], source='other_issuer')
        self.assertEqual(self.rows()[0]['phases'], OPEN)

    def test_exact_record_ids_matter_even_if_independent_issuers_name_the_same_kind(self):
        self.record('access-a', ACCESS, 2, 3)
        self.record('access-b', ACCESS, 2, 3)
        self.inventory('first', ['access-a'])
        self.inventory('second', ['access-b'], source='other_issuer')
        self.assertEqual(self.rows()[0]['phases'], OPEN)
        self.inventory('first', ['access-a', 'access-b'])
        self.inventory('second', ['access-b', 'access-a'], source='other_issuer')
        self.assertEqual(self.rows()[0]['phases'], ['q2'])

    def test_invalid_member_lists_and_extra_fields_are_rejected(self):
        self.record('access', ACCESS, 2, 3)
        for extra in ({}, {'member_ids': []}, {'member_ids': 'access'}, {'member_ids': [True]},
                      {'member_ids': ['']}, {'member_ids': ['access', 'access']},
                      {'member_ids': ['access'], 'phase': 'q2'}):
            with self.subTest(extra=extra):
                self.record('inventory', INVENTORY, 5, 6, source='issuer', **extra)
                with self.assertRaises(ValueError):
                    self.rows()
        self.inventory('inventory', ['access'])
        self.record('access', ACCESS, 2, 3, member_ids=['access'])
        with self.assertRaises(ValueError):
            self.rows()

    def test_legacy_record_replays_only_in_legacy_profile(self):
        self.record('access', ACCESS, 2, 3)
        self.record('bare-inventory', INVENTORY, 5, 6, source='issuer')
        legacy = self.rows('Lab02-task-observer-input/1')[0]
        self.assertEqual(legacy['phases'], ['q2'])
        self.assertEqual(legacy['observer_profile'], 'Lab02-context-task-replay/1')
        with self.assertRaises(ValueError):
            self.rows()
        self.inventory('bare-inventory', ['access'])
        migrated = self.rows()[0]
        self.assertEqual(migrated['phases'], legacy['phases'])
        self.assertEqual(migrated['observer_profile'], 'Lab02-context-task-replay/2')

    def test_completion_is_causal_permanent_and_scoped_to_one_task_instance(self):
        complete = 'task_completion_recorded'
        self.sources['worker'] = {'kinds': [complete], 'max_age_ns': 1}
        self.roster.append(dict(self.roster[0], task_id='next-instance'))
        self.record('access', ACCESS, 1, 3)
        self.inventory('inventory', ['access'])
        self.record('end', complete, 5, 10, source='worker')
        self.record('still-incident', INCIDENT, 21, 22, source='context')
        self.record('other', BENIGN, 1, 2, source='context', task='next-instance')
        rows = self.rows()
        first, *later = [r for r in rows if r['task_id'] == 'a']
        self.assertEqual((first['phases'], first['task_applicability']), (['q2'], 'unverified'))
        for r in later:
            self.assertEqual((r['reason'], r['task_applicability'], r['evidence_ids']),
                             (complete, 'closed', ['end']))
            self.assertEqual(r['phases'], ['q0', *OPEN])
        self.assertTrue(all(r['phases'] == ['q0'] and r['task_applicability'] == 'unverified'
                            for r in rows if r['task_id'] == 'next-instance'))

    def test_provenance_receipt_is_observed_but_cannot_resolve_purpose_or_count_as_mechanism(self):
        kind = 'task_provenance_recorded'
        self.sources['registry'] = {'kinds': [kind], 'max_age_ns': 90}
        self.index.pop('case')
        self.record('origin', kind, 2, 3, source='registry')
        row = self.rows()[0]
        self.assertEqual((row['phases'], row['evidence_ids']), (['q0', *OPEN], ['origin']))
        self.record('case', INCIDENT, 1, 2, source='context')
        self.record('access', ACCESS, 2, 3)
        self.inventory('inventory', ['access', 'origin'])
        self.assertEqual(self.rows()[0]['phases'], OPEN)
