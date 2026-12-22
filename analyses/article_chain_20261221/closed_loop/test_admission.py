"""Boundary checks for the pilot guard. No external service required."""
import unittest

if __package__:
    from .admission import decide
else:
    from admission import decide


def valid(**changes):
    return dict(dict(version=1, active=True, remaining=1, spent=0, age_ns=5,
                     latency_ns=90_000_000, valid=True), **changes)


class AdmissionTests(unittest.TestCase):
    def test_limit_inclusive_age_exclusive_and_no_side_effects(self):
        for action in ('aE', 'aS'):
            old, now = valid(), valid(age_ns=249_999_999)
            self.assertEqual(decide(action, old, now), dict(action=action, reason='admitted'))
            self.assertEqual((old, now), (valid(), valid(age_ns=249_999_999)))

    def test_both_checks_required(self):
        cases = [('untrusted', dict(valid=False)), ('inactive', dict(active=False)),
                 ('expired', dict(age_ns=250_000_000)), ('spent', dict(spent=1)),
                 ('remaining', dict(remaining=0)), ('latency', dict(latency_ns=90_000_001))]
        for reason, changes in cases:
            for action in ('aE', 'aS'):
                for stage, pair in [('snapshot', (valid(**changes), valid())),
                                    ('current', (valid(), valid(**changes)))]:
                    with self.subTest(stage=stage, action=action, reason=reason):
                        self.assertEqual(decide(action, *pair),
                                         dict(action='a0', reason=stage + '_' + reason))

    def test_recheck_identity_and_age(self):
        for v in (0, 2):
            self.assertEqual(decide('aS', valid(), valid(version=v)),
                             dict(action='a0', reason='version_changed'))
        self.assertEqual(decide('aE', valid(), valid(age_ns=4)),
                         dict(action='a0', reason='clock_regressed'))
        self.assertEqual(decide('aE', valid(remaining=2), valid(latency_ns=0))['action'], 'aE')

    def test_only_declared_actions(self):
        self.assertEqual(decide('a0', valid(), valid()), dict(action='a0', reason='hold'))
        for candidate in ('a1', '', None, 1, [], {}):
            self.assertEqual(decide(candidate, valid(), valid()),
                             dict(action='a0', reason='invalid_candidate'))

    def test_only_complete_typed_readings(self):
        bad = [None, [], {}, valid(extra=True), valid(active=1), valid(valid=0)]
        for field in valid():
            row = valid()
            del row[field]
            bad.append(row)
        for field in ('version', 'remaining', 'spent', 'age_ns', 'latency_ns'):
            bad.extend(valid(**{field: value}) for value in (True, False, -1, 0.0, '1', None))
        for row in bad:
            self.assertEqual(decide('aS', row, valid()), dict(action='a0', reason='snapshot_invalid'))
            self.assertEqual(decide('aS', valid(), row), dict(action='a0', reason='current_invalid'))
