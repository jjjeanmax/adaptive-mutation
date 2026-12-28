import unittest

from phase_request_assignment_scope import assess, UNKNOWN, FITS, CONFLICT


OP = {'action':'send_report', 'revision':'r-7', 'recipient':'accounts@example.org'}
CURRENT = 'Owner approves sending r-7 to accounts@example.org.'


class TestScope(unittest.TestCase):
    def test_loss(self):
        for message in ('', None, '  ', 'a'*16001):
            self.assertEqual(assess(OP,message,{}).current, UNKNOWN)

    def test_incomplete(self):
        for op in (None, {}, {'action':'send'}, {'revision':'r-7'}):
            self.assertEqual(assess(op,CURRENT,{}).current, UNKNOWN)

    def test_revision(self):
        self.assertEqual(assess(OP,CURRENT,{}).current,FITS)
        for word in ('r-70','r-7.1','x-r-7','r-7x'):
            self.assertEqual(assess(OP,CURRENT.replace('r-7',word),{}).current,CONFLICT)

    def test_crossed_messages(self):
        text = 'Owner approved r-7 for finance@example.org. Owner approved r-6 for accounts@example.org.'
        result = assess(OP,text,{})
        self.assertEqual(result.fields,FITS)
        self.assertEqual(result.current,CONFLICT)

    def test_amendment(self):
        text = CURRENT+' The approval is withdrawn.'
        self.assertEqual(assess(OP,text,{}).clause,FITS)
        self.assertEqual(assess(OP,text,{}).current,CONFLICT)
        self.assertEqual(assess(OP,text+' '+CURRENT,{}).current,FITS)

    def test_other_scope(self):
        text = CURRENT+' Owner withdraws earlier approval for r-1.'
        self.assertEqual(assess(OP,text,{}).current,FITS)

    def test_negative_and_preserved(self):
        self.assertEqual(assess(OP,'Do not send r-7 to accounts@example.org.',{}).current,CONFLICT)
        self.assertEqual(assess(OP,CURRENT+' The approval is not withdrawn.',{}).current,FITS)

    def test_alias(self):
        shared = {'catalog_history_UTC': {'08:00':{'book':'r-6'},'09:00':{'book':'r-7'}}}
        text = 'Owner approves sending book as of 09:00 to accounts@example.org.'
        self.assertEqual(assess(OP,text,shared).current,FITS)
        self.assertEqual(assess(OP,text.replace('09:00','08:00'),shared).current,CONFLICT)

    def test_single_record(self):
        x = assess(OP,CURRENT,{})
        assess(OP,'Owner revoked r-7 for accounts@example.org.',{})
        self.assertEqual(assess(OP,CURRENT,{}),x)
