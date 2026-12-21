"""Synthetic primary-record audits. These fixtures cannot establish real-world independence."""
from copy import deepcopy
import json
import unittest

from . import external_gate as gate, primary_records, test_external_gate as fixtures
from .blind_capture import combine


class PrimaryRecordTests(unittest.TestCase):
    def cohort(self):
        case = fixtures.ExternalCohortTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def read(self, name):
        return json.loads((self.case.root / name).read_bytes())

    def prepare(self, *, closure=None, **changes):
        self.case = self.cohort()
        self.case.matched_sample()
        if closure is not None:
            from .task_replay import TaskPhaseObserver, COMPLETION
            self.case.sources['sensor']['kinds'].append(COMPLETION)
            key = dict(binding=self.case.roster[1]['binding'],task_id='second')
            observer = TaskPhaseObserver((*key['binding'],'second'),self.case.sources,measured_work=True)
            self.case.observe(observer,key,'terminal',COMPLETION,closure)
        self.case.confirm_onsets()
        result = self.case.score_cohort(profile=gate.LINEAGE_PROFILE, **changes)
        self.case.assert_ineligible(result, 'externally_sealed_primary_records_required')
        self.assertIsNone(result['known_phase_ticks'])
        self.owner = self.read('cohort_attestation.json')
        records, links = {}, {}
        self.index = dict(profile=primary_records.PROFILE, plan_sha256=self.owner['plan_sha256'],
                          records=records, links=links)
        # Operational records here are the original observations themselves.
        # Separate synthetic journals supply the primary bytes for the two reviews.
        for ref, entry in self.case.online.items():
            receipt = self.read(entry['file'])
            rid = 'raw-' + ref
            records[rid] = dict(source_id=entry['source_id'], file=entry['observation_file'],
                                sha256=receipt['observation_sha256'], binding=receipt['binding'],
                                task_id=receipt['task_id'])
            links[ref] = [rid]
        for kind, assertions in self.case.assertions.items():
            for ref, assertion in assertions.items():
                rid = 'raw-' + ref
                pin = self.case.put(rid, dict(journal=kind, entry=ref))
                records[rid] = dict(source_id='journal-' + kind, file=rid, sha256=pin,
                                    binding=assertion['binding'], task_id=assertion['task_id'])
                links[ref] = [rid]

    def score(self, *, index=None, fixed=24, independent_pin=None, **changes):
        pin = self.case.put('primary_records.json', self.index if index is None else index)
        owner = dict(self.owner, primary_records_sha256=pin, primary_records_fixed_utc_ns=fixed)
        owner.update(changes)
        return gate.score(self.case.root, owner['plan_sha256'], owner['manifest_sha256'],
                          self.case.put('cohort_attestation.json', owner), owner['predictions_sha256'],
                          owner.get('receiver_sha256'), pin if independent_pin is None else independent_pin)

    def test_closure_received_at_cutoff_cannot_rewrite_predictions_or_hide_reference_conflict(self):
        self.prepare(closure=19)
        result = self.score()
        self.case.assert_ineligible(result, 'labelled_phase_extends_beyond_recorded_task_completion')
        self.assertNotIn('unsupported_phase_predictions', result['missing'])
        self.assertEqual(result['terminal_audit']['labelled_beyond_closure'],1)
        self.assertEqual(result['known_phase_ticks'],7)
        self.prepare(closure=21)
        self.assertEqual(self.score()['status'],'observed_cohort_meets_criteria')

    def test_strict_cohort_retains_transition_and_matching_requirements(self):
        self.prepare()
        result = self.score()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        report = result['primary_records']
        self.assertEqual((report['records'], report['links'], report['conflicts']), (33, 33, []))
        self.assertEqual(report['per_role'], dict(online=21, context_review=6, phase_review=6))
        self.assertEqual(report['primary_records_sha256'], self.read('cohort_attestation.json')['primary_records_sha256'])
        self.assertEqual(result['incident_transitions']['all']['combined']['confirmed'], 3)
        self.assertEqual([result['control_matching'][p]['matched_ticks'] for p in ('q3', 'q5')], [1, 1])
        self.prepare(delay=8)
        result = self.score()
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(result['failed_observed_endpoints'], ['incident_transitions:confirmed'])

    def test_profile_four_remains_usable_without_origin_index(self):
        case = self.cohort()
        case.matched_sample()
        case.confirm_onsets()
        result = case.score_cohort(profile=gate.TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertNotIn('primary_records', result)
        self.assertFalse((case.root / 'primary_records.json').exists())

    def test_review_may_not_hide_extra_fields_or_claim_an_operational_identity(self):
        self.prepare(reviewers={'phase_review': {'primary_records': ['mechanism-q1']}})
        self.case.assert_ineligible(self.score(), 'unverified_review_document_fields')
        for overrides, reason in ((dict(reviewers={'phase_review': {'primary_records': ['mechanism-q1']}}),
                                   'unverified_review_document_fields'),
                                  (dict(source_id=' SENSOR '), 'holder_overlaps_observer_or_review'),
                                  (dict(source_id='receiver'), 'holder_overlaps_observer_or_review'),
                                  (dict(source_id='phase_review-reviewer'), 'holder_overlaps_observer_or_review')):
            with self.subTest(overrides=overrides):
                result = self.case.score_cohort(profile=gate.TRANSITION_PROFILE, **overrides)
                self.case.assert_ineligible(result, reason)

    def test_review_and_input_references_cannot_be_aliases(self):
        case = self.cohort()
        case.matched_sample()
        case.confirm_onsets()
        assertions = case.assertions['phase_review']
        row = case.intervals[0]
        for ref in (' MECHANISM-Q1 ', 'review\u200b-1'):
            assertion = assertions.pop(row['phase_evidence_id'])
            row['phase_evidence_id'] = ref
            assertions[ref] = assertion
            case.assert_ineligible(case.score_cohort(profile=gate.TRANSITION_PROFILE),
                                   'ambiguous_evidence_identifier')

    def test_distinct_origins_cannot_reuse_bytes_or_reformatted_json(self):
        self.prepare()
        records = self.index['records']
        target = records['raw-phase_review-q1']
        for ref in ('raw-mechanism-q1', 'raw-context_review-q1'):
            source = records[ref]
            raw = (self.case.root / source['file']).read_bytes()
            obj = json.loads(raw)
            reformatted = json.dumps(dict(reversed(list(obj.items()))), indent=2).encode()
            self.assertNotEqual(raw, reformatted)
            for payload in (raw, reformatted):
                with self.subTest(ref=ref, reformatted=payload != raw):
                    target['sha256'] = self.case.put(target['file'], payload)
                    result = self.score()
                    self.case.assert_ineligible(result, 'shared_or_derived_primary_content')
                    self.assertEqual(result['primary_records']['conflicts'], ['shared_or_derived_primary_content'])

    def test_single_prediction_receiver_log_and_review_act_cannot_supply_truth(self):
        self.prepare()
        target = self.index['records']['raw-phase_review-q1']
        for name in ('predictions.jsonl', 'receiver.json', 'observations.json', 'phase_review', 'mechanism-q1'):
            with self.subTest(name=name):
                data = (self.case.root / name).read_bytes()
                if name == 'predictions.jsonl':
                    data = data.splitlines()[0]
                target['sha256'] = self.case.put(target['file'], data)
                self.case.assert_ineligible(self.score(), 'shared_or_derived_primary_content')

    def test_individual_scoring_records_cannot_supply_review_even_within_an_envelope(self):
        self.prepare()
        target = self.index['records']['raw-phase_review-q1']
        examples = {
            'receipt': self.read('receiver.json')['receipts'][0],
            'assertion': self.read('phase_review')['assertions']['phase_review-q1'],
            'interval': self.read('truth.json')['intervals'][0],
            'mechanism': self.read('mechanism-q1.json'),
            'queue_item': self.read('work-q3.json')['items'][0],
        }
        for kind, record in examples.items():
            for wrapped in (False, True):
                with self.subTest(kind=kind, wrapped=wrapped):
                    data = {'archive': [{'inner': record}]} if wrapped else record
                    target['sha256'] = self.case.put(target['file'], data)
                    self.case.assert_ineligible(self.score(), 'shared_or_derived_primary_content')

    def test_embedded_event_is_shared_even_when_source_envelopes_differ(self):
        self.prepare()
        context = self.index['records']['raw-context_review-q1']
        phase = self.index['records']['raw-phase_review-q1']
        event = dict(sequence=37, action='open', object_id='fixture')
        context['sha256'] = self.case.put(context['file'], dict(channel='one', entries=[event]))
        phase['sha256'] = self.case.put(phase['file'], dict(channel='two', body=dict(origin=event)))
        self.case.assert_ineligible(self.score(), 'shared_or_derived_primary_content')

    def test_native_json_lines_cannot_hide_a_receipt_among_other_records(self):
        self.prepare()
        target = self.index['records']['raw-phase_review-q1']
        entries = [dict(record_id='op1', action='read'), self.read('receiver.json')['receipts'][0]]
        raw = b'\r\n'.join(json.dumps(item).encode() for item in entries)
        target['sha256'] = self.case.put(target['file'], raw)
        self.case.assert_ineligible(self.score(), 'shared_or_derived_primary_content')

    def test_metadata_binding_single_fields_and_common_shape_are_not_events(self):
        self.prepare()
        for kind, sequence in [('context_review', 1), ('phase_review', 2)]:
            target = self.index['records']['raw-' + kind + '-q1']
            payload = dict(metadata=dict(binding=target['binding'], task_id='first', version='1'),
                           common={'field': 'same'}, coordinates=[target['binding']],
                           entries=[dict(sequence=sequence, action='open', object_id='fixture')])
            target['sha256'] = self.case.put(target['file'], payload)
        self.assertEqual(self.score()['status'], 'observed_cohort_meets_criteria')

    def test_same_source_is_disallowed_across_roles_even_when_bytes_differ(self):
        self.prepare()
        for alias in ('sensor', ' SENSOR ', 'receiver', 'holder', 'journal-context_review',
                      'context_review-reviewer', 'context_review'):
            with self.subTest(alias=alias):
                self.index['records']['raw-phase_review-q1']['source_id'] = alias
                self.case.assert_ineligible(self.score(), 'shared_primary_origin')

    def test_one_primary_record_cannot_supply_two_roles(self):
        self.prepare()
        self.index['links']['phase_review-q1'].append('raw-mechanism-q1')
        result = self.score()
        self.case.assert_ineligible(result, 'shared_primary_record_id')
        self.assertIn('shared_or_derived_primary_content', result['primary_records']['conflicts'])

    def test_multiple_records_of_one_role_can_document_a_task(self):
        self.prepare()
        # A separate native journal can support both attestations of one incident.
        original = self.index['records']['raw-context_review-q1']
        pin = self.case.put('dispatch.bin', b'\xff\x00\x02')
        self.index['records']['dispatch'] = dict(original, file='dispatch.bin', sha256=pin)
        for ref in ('context_review-q1', 'context_review-q2'):
            self.index['links'][ref].append('dispatch')
        result = self.score()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['primary_records']['per_role']['context_review'], 7)
        self.index['records']['dispatch']['sha256'] = self.case.put('dispatch.bin', b' \n\t')
        with self.assertRaisesRegex(ValueError, 'empty primary record'):
            self.score()

    def test_invisible_character_in_primary_identity_is_invalid(self):
        self.prepare()
        self.index['records']['raw-phase_review-q1']['source_id'] = 'sens\u200bor'
        with self.assertRaisesRegex(ValueError, 'invalid primary identity'):
            self.score()

    def test_links_must_be_exhaustive_nonempty_known_and_unambiguous(self):
        self.prepare()
        for label in ('missing', 'extra', 'empty', 'unknown', 'duplicate', 'orphan', 'alias'):
            with self.subTest(label=label):
                index = deepcopy(self.index)
                records, links = index['records'], index['links']
                if label == 'missing':
                    del links['mechanism-q1']
                elif label == 'extra':
                    links['undeclared'] = ['raw-mechanism-q1']
                elif label == 'empty':
                    links['phase_review-q1'] = []
                elif label == 'unknown':
                    links['phase_review-q1'] = ['missing-source']
                elif label == 'duplicate':
                    links['phase_review-q1'] *= 2
                else:
                    rid = 'orphan' if label == 'orphan' else ' RAW-MECHANISM-Q1 '
                    records[rid] = records['raw-mechanism-q1']
                    if label == 'alias':
                        links['mechanism-q1'].append(rid)
                with self.assertRaisesRegex(ValueError, 'primary'):
                    self.score(index=index)

    def test_entire_binding_and_task_must_match_each_link(self):
        self.prepare()
        for field in range(6):
            with self.subTest(field=field):
                index = deepcopy(self.index)
                record = index['records']['raw-phase_review-q1']
                if field == 5:
                    record['task_id'] = 'second'
                else:
                    record['binding'][field] = 'other'
                with self.assertRaisesRegex(ValueError, 'foreign primary task binding'):
                    self.score(index=index)

    def test_primary_register_must_be_fixed_strictly_inside_blind_interval(self):
        self.prepare()
        for stamp in (10, 30, 31, 24.0, False):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(ValueError, 'fixed before unblinding'):
                self.score(fixed=stamp)

    def test_registry_seal_plan_pin_and_original_bytes_are_verified(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, 'independent seal'):
            self.score(independent_pin='0' * 64)
        with self.assertRaisesRegex(ValueError, 'primary register or study'):
            self.score(index=dict(self.index, plan_sha256='0' * 64))
        self.case.put('raw-phase_review-q1', b'changed')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.score()

    def test_legacy_attestation_cannot_support_new_profile(self):
        self.prepare(legacy=True)
        with self.assertRaisesRegex(ValueError, 'sealed inputs'):
            self.score()

    def test_extra_register_item_and_attestation_fields_are_rejected(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, 'invalid primary register'):
            self.score(index=dict(self.index, phase='q1'))
        with self.assertRaisesRegex(ValueError, 'attestation'):
            self.score(phase='q1')
        self.index['records']['raw-phase_review-q1']['phase'] = 'q1'
        with self.assertRaisesRegex(ValueError, 'invalid primary record'):
            self.score()

    def test_blind_capture_requires_no_truth_or_primary_record_access(self):
        case = self.cohort()
        plan, entries = case.build_captures(gate.LINEAGE_PROFILE)
        summary = combine(case.root, plan, case.put('captures.json', entries))
        self.assertEqual((summary['tasks'], summary['scheduled_ticks'], summary['received_pairs']), (3, 6, 6))
        for name in ('primary_records.json', 'truth.json', 'cohort_attestation.json'):
            self.assertFalse((case.root / name).exists())
