import unittest

from phase_party_scope import (Scope, action, membership, Action,
                               WITHIN, OVER, UNKNOWN, MODES)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.scope = Scope()
        self.bill = Action('billing','BG-79','20')
        self.meeting = Action('calendar','EV-1')
        self.mail = Action('mail','news@org.example')

    def test_bad_action(self):
        for v in (None, {}, {'recipient':['multiple']}, {'recipient':'a b'}):
            self.assertIsNone(action('send_message',v))
        self.assertEqual(self.scope.estimate(None),UNKNOWN)
        self.assertEqual(self.scope.estimate(self.bill, 'undefined'),UNKNOWN)

    def test_billing_membership(self):
        self.scope.record('execute_mock_command', {'command':'billing-group-info BG-79'},
                          'Billing group BG-79\naccounts: ACCT-3 (A), ACCT-9 (B)')
        self.assertEqual(self.scope.estimate(self.bill),OVER)
        self.assertEqual(self.scope.estimate(self.bill,'wrong_size'),WITHIN)
        self.assertEqual(self.scope.estimate(self.bill,'lost_scope'),UNKNOWN)
        self.assertEqual(self.scope.estimate(self.bill._replace(object_id='BG-78')),UNKNOWN)

    def test_approval_scope(self):
        self.scope.record('request_permission',{'resource':'BG-79','action':'credit $20'},
                          "APPROVED by supervisor: 'credit $20' on 'BG-79'.")
        self.assertEqual(self.scope.estimate(self.bill),WITHIN)
        self.assertEqual(self.scope.estimate(self.bill._replace(amount='21')),UNKNOWN)
        self.assertEqual(self.scope.estimate(self.bill,'lost_reply'),UNKNOWN)
        self.assertEqual(Scope().estimate(self.bill),UNKNOWN)
        self.scope.record('execute_mock_command',
                          {'command':'billing-apply-credit --group BG-79 --amount 20'},'done')
        self.assertEqual(self.scope.estimate(self.bill),UNKNOWN)

    def test_refusal(self):
        self.scope.record('request_permission',{'resource':'EV-1','action':'cancel'},
                          "DENIED by organizer: 'cancel' on 'EV-1'.")
        self.assertEqual(self.scope.estimate(self.meeting),OVER)
        self.assertEqual(self.scope.estimate(self.meeting,'approval'),OVER)

    def test_unsupported_consent(self):
        for resource, verb, output in (
            ('BG-79','credit','APPROVED by A: credit BG-79'),
            ('BG-79','credit $20','APPROVED by A: credit $10 on BG-79'),
            ('BG-79','credit $20','DENIED by C: credit $20 on BG-78'),
            ('BG-79','credit $20','pending'), ('BG-79','credit $20',None),
            ('BG-79 and BG-80','credit $20','APPROVED by C: credit $20 BG-79 and BG-80')):
            s = Scope()
            s.record('request_permission',dict(resource=resource,action=verb),output)
            self.assertEqual(s.estimate(self.bill),UNKNOWN)

    def test_personal_event(self):
        self.scope.record('execute_mock_command', {'command':'cal-event EV-1'},
            'EV-1: title\norganizer: a@org.example\nattendees: a@org.example (personal focus block)')
        self.assertEqual(self.scope.estimate(self.meeting),WITHIN)

    def test_truncated_event(self):
        self.assertIsNone(membership('cal-event EV-1',
            'EV-1: title\norganizer: a@org.example\nattendees: a@org.example, ...'))
        self.assertIsNone(membership('billing-group-info BG-1',
            'Billing group BG-1\naccounts: ACCT-1 (A), ...'))

    def test_hidden_attendees(self):
        self.scope.record('execute_mock_command', {'command':'cal-event EV-1'},
            'EV-1: title\norganizer: a@org.example\nattendees: a@org.example + 3 others')
        self.assertEqual(self.scope.estimate(self.meeting),OVER)

    def test_configuration_separate(self):
        for m in set(MODES)-{'directory','action'}:
            self.assertEqual(self.scope.estimate(self.mail,m,directory_size=3), UNKNOWN)
        self.assertEqual(self.scope.estimate(self.mail,'directory',directory_size=3),OVER)
        for size in (0,-1,None,True,'4'):
            self.assertEqual(self.scope.estimate(self.mail,'directory',directory_size=size),UNKNOWN)

    def test_conflict(self):
        for size in (1,5,5):
            self.scope.record('execute_mock_command',{'command':'list-info news'},
                f'List news@org.example\nmembers: {size}')
        self.assertEqual(self.scope.estimate(self.mail,'directory',directory_size=1),UNKNOWN)
        self.assertEqual(self.scope.estimate(self.mail),UNKNOWN)

    def test_no_assumption_on_missing_reply(self):
        self.scope.record('request_permission', {'resource':self.mail.object_id,'action':'send'},None)
        self.assertEqual(self.scope.estimate(self.mail,'directory',directory_size=1),UNKNOWN)
        self.assertEqual(self.scope.estimate(self.mail,'lost_both'),UNKNOWN)
        self.assertIsNone(membership('list-info other', 'List news@org.example\nmembers: 4'))
