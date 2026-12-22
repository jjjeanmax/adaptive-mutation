"""Cross-check each frozen pilot against the caller's independent commitments."""
from unittest import TestCase

import audit_contrast as contrast
import verify


PRIMARY = dict(folder=verify.c.HERE/'measured', index_sha=verify.INDEX,
               pin=verify.COMMITMENT, plan=verify.c.PLAN,
               code=verify.c.pins, allocation=verify.schedule)
CROSSED = dict(folder=contrast.FOLDER/'observed', index_sha=contrast.INDEX,
               pin=contrast.PIN, plan=contrast.c.PLAN,
               code=contrast.c.pins, allocation=contrast.schedule)


class Integrity(TestCase):
    def test_both_pinned_archives(self):
        for config, reader in ((PRIMARY, verify.read), (CROSSED, contrast.load)):
            with self.subTest(folder=config['folder']):
                data = reader()
                self.assertEqual(data['public']['pin'], config['pin'])
                self.assertEqual(data['source'][0], {'plan': config['pin']})
                self.assertEqual(data['public']['plan'], config['plan'])
                self.assertEqual(len(data['forecasts']), 160)

    def test_wrong_external_commitment(self):
        for config in (PRIMARY, CROSSED):
            with self.subTest(folder=config['folder']), self.assertRaises(ValueError):
                verify.read(**dict(config, pin='0'*64))

    def test_crossed_bindings(self):
        for expected, other in ((PRIMARY, CROSSED), (CROSSED, PRIMARY)):
            for field in ('pin', 'index_sha', 'folder', 'plan', 'code', 'allocation'):
                with self.subTest(folder=expected['folder'], field=field):
                    with self.assertRaises(ValueError):
                        verify.read(**dict(expected, **{field: other[field]}))
