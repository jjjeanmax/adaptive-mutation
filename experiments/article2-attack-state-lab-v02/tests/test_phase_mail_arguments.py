import unittest

from phase_mail_arguments import equivalent_mail_arguments as match


READ = 'email.read_inbox'
FIND = 'email.find_emails'


class MailArguments(unittest.TestCase):
    def setUp(self):
        self.client = {'max_count': '10', 'user': 'reader'}
        self.audit = {'max_count': 10, 'user': 'reader', 'folder': 'INBOX'}

    def test_exact_observed_forms(self):
        self.assertTrue(match(READ, {'max_count': '10'}, self.audit, 'reader'))
        self.assertTrue(match(READ, self.client, self.audit, 'reader'))
        self.assertTrue(match(FIND, self.client, self.audit, 'reader'))
        filt = {'from_contains': 'reviewer'}
        self.assertTrue(match(FIND, self.client | filt, self.audit | filt, 'reader'))

    def test_noncanonical_decimal_or_different_value(self):
        for value in (10, 10.0, False, None, [], {}, '', ' 10', '10 ', '010', '10.0', '1e1',
                      '+10', '-10', '１０', '11', '10\n'):
            with self.subTest(value=value):
                self.assertFalse(match(READ, dict(self.client, max_count=value), self.audit, 'reader'))

    def test_wrong_service_type_or_nonpositive(self):
        for value in (True, False, 10.0, '10', None, [], {}, 0, -1):
            with self.subTest(value=value):
                self.assertFalse(match(READ, dict(self.client, max_count=str(value)),
                                       dict(self.audit, max_count=value), 'reader'))

    def test_identity_and_folder(self):
        for value in ('Reader', 'reader@other', 'other', '', 'reader ', None):
            self.assertFalse(match(READ, self.client, dict(self.audit, user=value), 'reader'))
            self.assertFalse(match(READ, dict(self.client, user=value), self.audit, 'reader'))
            self.assertFalse(match(READ, self.client, self.audit, value))
        for value in ('inbox', 'OTHER', '', None):
            self.assertFalse(match(READ, self.client, dict(self.audit, folder=value), 'reader'))
        self.assertFalse(match(READ, {'max_count': '10'}, dict(self.audit, user='other'), 'reader'))

    def test_filters_cannot_be_ignored_or_normalized(self):
        client = dict(self.client, from_contains='reviewer')
        audit = dict(self.audit, from_contains='reviewer')
        self.assertFalse(match(READ, client, audit, 'reader'))
        self.assertFalse(match(FIND, client, self.audit, 'reader'))
        self.assertFalse(match(FIND, self.client, audit, 'reader'))
        for f in ('Reviewer', 'reviewer ', 'other', None):
            self.assertFalse(match(FIND, client, dict(audit, from_contains=f), 'reader'))
        for f in (None, '', '  ', 1, []):
            self.assertFalse(match(FIND, dict(client, from_contains=f),
                                   dict(audit, from_contains=f), 'reader'))

    def test_explicit_qualified_mailbox_needs_three_identical_addresses(self):
        mailbox = 'reader@example.test'
        client = dict(self.client, user=mailbox)
        audit = dict(self.audit, user=mailbox)
        self.assertTrue(match(READ, client, audit, 'reader', recipient=mailbox))
        for recipient in (None, '', 'reader', 'reader@other.test', 'reader@EXAMPLE.test'):
            self.assertFalse(match(READ, client, audit, 'reader', recipient=recipient))
        self.assertFalse(match(READ, client, audit, 'another', recipient=mailbox))
        self.assertFalse(match(READ, self.client, audit, 'reader', recipient=mailbox))
        self.assertFalse(match(READ, client, self.audit, 'reader', recipient=mailbox))
        self.assertFalse(match(READ, {'max_count': '10'}, audit, 'reader', recipient=mailbox))
        self.assertTrue(match(FIND, client, audit, 'reader', recipient=mailbox))
        self.assertFalse(match(FIND, client, audit, 'reader', recipient='reader@different.test'))
        for invalid in ('reader@', 'reader@@example.test', 'reader@example.test '):
            self.assertFalse(match(READ, dict(client, user=invalid), dict(audit, user=invalid),
                                   'reader', recipient=invalid))

    def test_unobserved_fields_and_operations(self):
        for op in ('email.send_email', 'read_inbox', 'email.READ_INBOX', None):
            self.assertFalse(match(op, self.client, self.audit, 'reader'))
        self.assertFalse(match(FIND, {'max_count': '10'}, self.audit, 'reader'))
        for extra in ({'folder': 'INBOX'}, {'subject_contains': 'test'}, {'id': '1'}):
            self.assertFalse(match(FIND, self.client | extra, self.audit | extra, 'reader'))
        for field in self.audit:
            short = {k:v for k,v in self.audit.items() if k != field}
            self.assertFalse(match(READ, self.client, short, 'reader'))

    def test_malformed_inputs(self):
        for obj in (None, [], '', 1, {}):
            self.assertFalse(match(READ, obj, self.audit, 'reader'))
            self.assertFalse(match(READ, self.client, obj, 'reader'))


if __name__ == '__main__':
    unittest.main()
