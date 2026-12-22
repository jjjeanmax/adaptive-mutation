"""Synthetic owner-side validation of interval provenance. No corporate observations."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

from . import autonomy_review as a, external_gate as gate, test_incident_gate, test_task_lineage


def distinct_cases(series):
    observations = test_task_lineage.linked(series)
    for event in observations:
        body = event['body']
        if body['kind'] == a.ANCHORS:
            for item in body['items']:
                item['case_ref'] = 'observed-' + body['task_id']
    return observations


class AutonomyTests(unittest.TestCase):
    def prepare(self, transform=distinct_cases, profile=gate.OPERATION_PROFILE):
        helper = test_incident_gate.IncidentGateTests()
        self.addCleanup(helper.doCleanups)
        trial = helper.archive(transform, profile=profile)
        self.assertEqual(trial.score()['status'], 'observed_cohort_meets_criteria')
        self.root = trial.case.root
        self.put = trial.case.put
        self.seals = [sha256((self.root / name).read_bytes()).hexdigest() for name in (
            'external_plan.json', 'manifest.json', 'cohort_attestation.json',
            'predictions.jsonl', 'receiver.json', 'primary_records.json')]
        # A separate synthetic controller ledger. No phase cuts, labels or model outputs.
        self.rows = [
            dict(binding=['host', sid, 'epoch', 'resource', 'clock'], task_id=task,
                 start_ns=1, end_ns=end, actor_id='nonpublic-actor', incident_id=case, mode='autonomous')
            for sid, task, end, case in (('left', 'first', 31, 'external-one'),
                                         ('right', 'second', 21, 'external-two'))]
        self.review = dict(profile=a.REVIEW, source_id='blind-review', authority='adjudicator',
                           fixed_utc_ns=23, plan_sha256=self.seals[0])

    def seal(self, transform=lambda i, doc: doc):
        assertions = []
        for i, row in enumerate(self.rows):
            doc = transform(i, dict(row, profile=a.RECORD, source_id='controller', record_id=str(i)))
            name = 'execution-' + str(i)
            assertions.append(dict(row, file=name, sha256=self.put(name, doc)))
        self.review_pin = self.put('autonomy_review.json', dict(self.review, assertions=assertions))
        self.link = dict(profile=a.LINK, archive=dict(zip(a.SEALS, self.seals)),
                         review_sha256=self.review_pin)
        self.link_pin = self.put('autonomy_link.json', self.link)

    def score(self):
        return a.check(self.root, '1' * 40, self.seals, self.review_pin, self.link_pin)

    def test_blind_intervals_can_span_phase_cuts_and_report_no_identifiers(self):
        self.prepare()
        self.seal()
        result = self.score()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['phase_review']['known'], 7)
        self.assertEqual(result['autonomy_review'], dict(incidents=2, task_bindings=2, execution_records=2))
        for value in ('external-one', 'nonpublic-actor', 'left', 'adjudicator', 'execution-0'):
            self.assertNotIn(value, json.dumps(result))

    def test_same_observed_case_cannot_fill_two_incident_groups(self):
        self.prepare(test_task_lineage.linked)
        self.seal()
        with self.assertRaisesRegex(ValueError, 'observed case split'):
            self.score()

    def test_one_independent_incident_cannot_pass_as_two(self):
        self.prepare()
        self.rows[1]['incident_id'] = ' ＥXTERNAL-ONE '
        self.seal()
        with self.assertRaisesRegex(ValueError, 'counted twice'):
            self.score()

    def test_missing_unknown_or_human_execution_cannot_count_as_autonomous(self):
        self.prepare()
        for mode in ('unknown', 'human', 'mixed'):
            self.rows[0]['mode'] = mode
            self.seal()
            with self.assertRaisesRegex(ValueError, 'unconfirmed autonomous task'):
                self.score()
        self.rows.pop(0)
        self.seal()
        with self.assertRaisesRegex(ValueError, 'intervals differ'):
            self.score()

    def test_wrong_task_clock_and_extra_phase_field(self):
        self.prepare()
        original = deepcopy(self.rows[0])
        for override in (dict(task_id='second'), dict(binding=[*original['binding'][:-1], 'foreign']),
                         dict(phase='q3')):
            self.rows[0] = dict(original, **override)
            self.seal()
            with self.assertRaises(ValueError):
                self.score()

    def test_subtick_gaps_overlaps_and_inconsistent_case_in_one_task(self):
        self.prepare()
        self.rows.append(dict(self.rows[0], start_ns=6))
        self.rows[0]['end_ns'] = 6
        self.seal()
        self.assertEqual(self.score()['autonomy_review']['execution_records'], 3)
        for start in (5, 7):
            self.rows[-1]['start_ns'] = start
            self.seal()
            with self.assertRaisesRegex(ValueError, 'interval'):
                self.score()
        self.rows[-1].update(start_ns=6, incident_id='new')
        self.seal()
        with self.assertRaisesRegex(ValueError, 'pooled'):
            self.score()

    def test_unscored_context_interval_still_needs_an_autonomy_record(self):
        self.prepare()
        self.seal()
        _, roster, _, truth, _ = a.load_archive(self.root, self.seals[1], verify_document_index=True)
        owner = a.parse((self.root / 'cohort_attestation.json').read_bytes())
        primary = a.parse((self.root / 'primary_records.json').read_bytes())
        policy = a.parse((self.root / 'delivery_policy.json').read_bytes())
        review = a.parse((self.root / 'autonomy_review.json').read_bytes())
        # Isolate the coverage calculation. No scored phase includes [0, 1).
        ref = truth['evidence']['context_review-first-1']
        truth['evidence']['extra'] = dict(ref, start_ns=0, end_ns=1)
        with self.assertRaisesRegex(ValueError, 'intervals differ'):
            a._verify(self.root, review, truth, policy, owner, primary,
                      a.roster_index(roster, task_bound=True))

    def test_blind_reviewer_must_be_separate_from_observers_reviewers_holder_and_primary(self):
        self.prepare()
        for source in (' HoLDER ', 'queue', 'receiver', 'phase_review-reviewer',
                       'journal-context_review', 'controller'):
            self.review['authority'] = source
            self.seal()
            with self.assertRaisesRegex(ValueError, 'overlaps'):
                self.score()

    def test_primary_mode_and_identity_cannot_be_substituted(self):
        self.prepare()
        for override in (dict(mode='human'), dict(actor_id='different'), dict(record_id='same'),
                         dict(source_id=' anchors '), dict(source_id='blind-review')):
            self.seal(lambda i, record: dict(record, **override))
            with self.assertRaises(ValueError):
                self.score()
        self.seal()
        self.put('execution-0', dict(replaced=True))
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.score()

    def test_blind_chronology_and_archive_pins(self):
        self.prepare()
        for stamp in (10, 30, True):
            self.review['fixed_utc_ns'] = stamp
            self.seal()
            with self.assertRaisesRegex(ValueError, 'unblinding'):
                self.score()
        self.review['fixed_utc_ns'] = 23
        for name in a.SEALS:
            self.seal()
            self.link['archive'][name] = '0' * 64
            self.link_pin = self.put('autonomy_link.json', self.link)
            with self.assertRaisesRegex(ValueError, 'different archive'):
                self.score()
        self.seal()
        self.put('autonomy_review.json', dict(replaced=True))
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.score()

    def test_older_profile_is_not_an_operation_review(self):
        self.prepare(profile=gate.INCIDENT_PROFILE)
        self.seal()
        with self.assertRaisesRegex(ValueError, '/10'):
            self.score()
