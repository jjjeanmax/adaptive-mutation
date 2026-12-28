"""Passive numerical checks for delayed client observations."""
import unittest
from phase_client_history_copy import Envelope, Sender, Receiver, Call, Result, Note, Seen


def item(token='a', at=1, old='x', new='x', ok=True):
    return Note(token, old, new, at, at, ok)


def close(model, n, status=200):
    model.close(n.returned, Call(n.token,n.before,'GET',0,1),
                Result(n.token,n.after,status,False))


class TestCopies(unittest.TestCase):
    def setUp(self):
        self.sender = Sender('opening')
        self.reader = Receiver('opening')
        self.a, self.b, self.c = (item(k,i) for i,k in enumerate('abc', 1))
        self.rows = [self.a,self.b,self.c]
        self.envelopes = [self.sender.send(x) for x in self.rows]
        for x in self.rows:
            close(self.reader,x)

    def test_strictly_later(self):
        seen,notes = self.reader.release(4,(self.envelopes[-1],))
        self.assertEqual(seen,(Seen('a','x',1), Seen('c','x',3)))
        self.assertEqual(notes,(self.a._replace(received=3),self.c))
        self.assertEqual(self.reader.recovered,1)

    def test_duplicate_suppressed(self):
        _,notes = self.reader.release(4,tuple(self.envelopes))
        self.assertEqual(notes,tuple(self.rows))
        self.assertEqual(self.reader.recovered,0)

    def test_copy_returned_only_once(self):
        _,notes = self.reader.release(4,tuple(self.envelopes[1:]))
        self.assertEqual([x.token for x in notes],list('abc'))
        self.assertEqual(self.reader.recovered,1)

    def test_dropped_carrier(self):
        self.assertEqual(self.reader.release(4,()),((),()))
        self.assertEqual(self.reader.recovered,0)

    def test_previous(self):
        send,receive = Sender('previous'),Receiver('previous')
        for x in self.rows:
            carried = send.send(x)
            close(receive,x)
        self.assertEqual(carried.copy,self.b)
        self.assertEqual(receive.release(4,(carried,))[1][0].token,'b')
        with self.assertRaises(ValueError):
            self.reader.release(4,(carried,))

    def test_equal_source_times(self):
        for mode in ('opening','previous'):
            sender = Sender(mode)
            sender.send(self.a)
            self.assertIsNone(sender.send(item('other',1)).copy)

    def test_rotation(self):
        x=item('rot',4,'x','y')
        self.assertIsNone(self.sender.send(x).copy)
        self.assertEqual(self.sender.send(item('d',5,'y','y')).copy,x)
        with self.assertRaises(ValueError):
            self.sender.send(item('lost',6,'x','x'))

    def test_other_line(self):
        n = item('other',4,'y','y')
        close(self.reader,n)
        self.assertIsNone(self.sender.send(n).copy)
        with self.assertRaises(ValueError):
            self.reader.release(5,(Envelope(n,self.a),))

    def test_wrong_report(self):
        for extra in (self.a._replace(before='z'), self.a._replace(after='z'),
                      self.a._replace(ok=False),self.a._replace(token='unknown'),
                      self.a._replace(received=3),self.b, item('a',3)):
            with self.assertRaises(ValueError):
                self.reader.release(4,(Envelope(self.c,extra),))
        self.assertEqual(self.reader.recovered,0)

    def test_timestamp_boundaries(self):
        with self.assertRaises(ValueError):
            self.reader.release(3,(self.envelopes[2],))
        with self.assertRaises(ValueError):
            self.reader.release(4,(Envelope(item('c',4),self.a),))
        with self.assertRaises(ValueError):
            self.reader.release(4,(Envelope(item('c',2),self.a),))

    def test_unclosed(self):
        with self.assertRaises(ValueError):
            Receiver('opening').release(5,(self.envelopes[1],))

    def test_invalid_batch_atomic(self):
        with self.assertRaises(ValueError):
            self.reader.release(4,(self.envelopes[1],self.envelopes[1]))
        self.assertEqual(self.reader.recovered,0)
        self.assertFalse(self.reader._delivered)

    def test_commit_once(self):
        self.reader.release(4,(self.envelopes[2],))
        with self.assertRaises(ValueError):
            self.reader.release(5,(self.envelopes[2],))

    def test_unknown_status(self):
        reader = Receiver('opening')
        close(reader,self.a,None)
        close(reader,self.b)
        self.assertEqual(reader.release(4,(self.envelopes[1],))[1][0].ok,True)

    def test_multiple_ticks(self):
        reader = Receiver('opening')
        close(reader,self.a)
        self.assertEqual(reader.release(2,()),((),()))
        close(reader,self.b)
        self.assertEqual(reader.release(3,(self.envelopes[1],))[1][0].received,2)
        close(reader,self.c)
        self.assertEqual(reader.release(4,(self.envelopes[2],))[1],(self.c,))

    def test_no_reuse(self):
        for x in (self.a, item('x',2), item('x',4,'x','y',1)):
            with self.assertRaises(ValueError):
                self.sender.send(x)
        with self.assertRaises(ValueError):
            close(self.reader,self.c)

    def test_source_has_no_lost_row(self):
        sender = Sender('opening')
        self.assertIsNone(sender.send(self.b).copy)
        self.assertEqual(sender.send(self.c).copy,self.b)
        # Missing at the source: the local first row is not a service opening.
        with self.assertRaises(ValueError):
            self.reader.release(4,(Envelope(self.c,self.b),))
