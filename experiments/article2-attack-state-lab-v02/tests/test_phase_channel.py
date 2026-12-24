import unittest

from phase_channel import Channel, Receipt, Request


class TestChannel(unittest.TestCase):
    def setUp(self):
        self.opening=Request('s','task',2,'call',1,10)
        self.receipt=Receipt(self.opening,20,30,128)

    def enroll(self,wait=True,stamp=15):
        channel=Channel('s','task',2,wait)
        self.assertTrue(channel.register(self.opening,stamp))
        return channel

    def read(self,c,done=None,**kwargs):
        return c.resolve('call',self.receipt if done is None else done,
                         kwargs.get('arrival',40),kwargs.get('cut',50),128,
                         unique=kwargs.get('unique',True))

    def test_consumed_once(self):
        c=self.enroll()
        self.assertEqual(self.read(c).task,'task')
        self.assertEqual(self.read(c).reason,'missing')
        self.assertFalse(c.register(self.opening,60))

    def test_early_record_required_only_when_waiting(self):
        for stamp in (20,21,35):
            self.assertEqual(self.read(self.enroll(stamp=stamp)).reason,'late_registration')
            self.assertEqual(self.read(self.enroll(False,stamp)).task,'task')

    def test_must_match_original_endpoint(self):
        for field,x in [('task','other'),('session','s2'),('call','x'),('version',1),
                        ('serial',2),('issued',11),('serial',True)]:
            req=self.opening._replace(**{field:x})
            self.assertIsNone(self.read(self.enroll(),self.receipt._replace(request=req)).task)

    def test_failed_registration(self):
        for field,x in [('task','other'),('session','s2'),('call',''),('version',True),
                        ('serial',0),('issued',16)]:
            c=Channel('s','task',2,True)
            self.assertFalse(c.register(self.opening._replace(**{field:x}),15))
            self.assertIsNone(self.read(c).task)

    def test_duplicate_registration_and_missing(self):
        c=self.enroll()
        self.assertFalse(c.register(self.opening,16))
        self.assertIsNone(self.read(c).task)
        c=Channel('s','task',2,False)
        self.assertIsNone(self.read(c).task)
        self.assertFalse(c.register(self.opening,42))

    def test_cross_reservation(self):
        c=self.enroll()
        self.assertIsNone(self.read(c,unique=False).task)
        self.assertIsNone(self.read(c).task)

    def test_invalid_result_or_clock(self):
        for receipt in (self.receipt._replace(count=127), self.receipt._replace(start=9),
                        self.receipt._replace(end=41), self.receipt._replace(start=31)):
            self.assertIsNone(self.read(self.enroll(),receipt).task)
        self.assertIsNone(self.read(self.enroll(),cut=40).task)
        self.assertIsNone(self.read(self.enroll(False,45)).task)

    def test_closed(self):
        c=self.enroll()
        c.close()
        self.assertEqual(self.read(c).reason,'retired')
        self.assertFalse(c.register(self.opening,42))

    def test_already_delivered_serial(self):
        c=self.enroll()
        self.assertFalse(c.register(self.opening._replace(call='two'),17))
        self.assertTrue(c.register(self.opening._replace(call='three',serial=2),18))
        self.assertEqual(self.read(c).task,'task')
