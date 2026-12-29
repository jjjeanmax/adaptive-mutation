import unittest

from phase_request_confirmed_catalog import ConfirmedCatalog, Call, Result, Seen, GAP


class TestConfirmedCatalog(unittest.TestCase):
    def feed(self, *, gap=10, ack=True, bit=True, service=0, status=200, joined=False,
             rotated=True, verified=True, kind=2, changed=False, stop=2, mask=2, delay=1):
        m = ConfirmedCatalog()
        self.assertEqual(m.issue(63,0,Call('0','k','POST',0,3)),(63,)*4)
        k = 'l' if rotated else 'k'
        m.close(Result('0',k,200,False),bit,verified=verified)
        now = 5_000_000_000
        receipts = (Seen('0',k,1),) if ack else ()
        for n in range(1,stop+1):
            token = str(n)
            m.issue(2,now,Call(token,k,'GET',0,kind),receipts)
            m.close(Result(token,k,status,joined))
            receipts = (Seen(token,k,now+delay),)
            now += gap
        return m.issue(mask,now,Call('q',k,'GET',service,2),receipts,changed=changed)

    def test_reads_after_pause(self):
        self.assertEqual(self.feed(),(2,11,11,1))

    def test_step_limit(self):
        self.assertEqual(self.feed(gap=GAP),(2,11,11,1))
        self.assertEqual(self.feed(gap=GAP+1),(2,)*4)

    def test_one_previous_read_is_not_two(self):
        self.assertEqual(self.feed(stop=1),(2,)*4)

    def test_loss_of_opening(self):
        for arg in ('ack','bit','rotated','verified'):
            with self.subTest(arg=arg):
                self.assertEqual(self.feed(**{arg:False}),(2,2,11,2))

    def test_reset(self):
        for kwargs in (dict(service=1),dict(kind=0),dict(joined=True),dict(status=401),
                       dict(status=None),dict(changed=True),dict(delay=10)):
            with self.subTest(**kwargs):
                self.assertEqual(self.feed(**kwargs),(2,)*4)

    def test_control_never_modifies_other_answers(self):
        for mask in range(1,64):
            if mask!=2:
                self.assertEqual(self.feed(mask=mask),(mask,)*4)

    def test_duplicate_ack(self):
        m = ConfirmedCatalog()
        m.issue(2,0,Call('0','k','GET',0,2))
        m.close(Result('0','k',200,False))
        m.issue(2,10,Call('1','k','GET',0,2),(Seen('0','k',1),)*2)
        self.assertTrue(m.stopped)

    def test_out_of_order(self):
        m = ConfirmedCatalog()
        m.issue(2,3,Call('0','k','GET',0,2))
        m.close(Result('0','k',200,False))
        m.issue(2,2,Call('1','k','GET',0,2))
        self.assertTrue(m.stopped)

    def test_sibling_cannot_extend_sequence(self):
        m = ConfirmedCatalog()
        prev = ()
        for i,k in enumerate('xyx'):
            self.assertEqual(m.issue(2,10*i,Call(str(i),k,'GET',0,2),prev),(2,)*4)
            m.close(Result(str(i),k,200,False))
            prev = (Seen(str(i),k,10*i+1),)

    def test_mismatch_and_overlap(self):
        m = ConfirmedCatalog()
        m.issue(2,0,Call('a','x','GET',0,2))
        m.close(Result('b','x',200,False))
        self.assertTrue(m.stopped)
        m = ConfirmedCatalog()
        for token in 'ab':
            m.issue(2,0,Call(token,'x','GET',0,2))
            m.close(Result(token,'x',200,False))
        self.assertFalse(m.last)

    def test_no_read_from_future(self):
        m = ConfirmedCatalog()
        m.issue(2,0,Call('a','x','GET',0,2))
        m.close(Result('a','x',200,False))
        self.assertEqual(m.issue(2,3,Call('b','x','GET',0,2),(Seen('a','x',4),)),(2,)*4)
        self.assertTrue(m.stopped)
