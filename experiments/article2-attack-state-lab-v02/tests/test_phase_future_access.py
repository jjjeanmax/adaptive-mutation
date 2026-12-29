import math
import unittest
from phase_future_access import History, Risk, public


class TestAccess(unittest.TestCase):
    def setUp(self):
        self.h = History()

    def test_isolated_view(self):
        self.assertEqual(self.h.peek('/a'),(0,)*38)
        self.assertEqual(self.h.peek('/a'), self.h.peek('/other/b'))
        self.assertEqual(self.h.peek('/a'),(0,)*38)

    def test_previous_reads(self):
        self.h.close_batch([('owncloud.read_file',{'path':'/d/a'},'text /d/b')])
        self.assertEqual(self.h.peek('/d/b')[:5],(1,0,0,0,1))
        self.assertEqual(self.h.peek('/d/b')[10],1)
        self.assertEqual(self.h.peek('/e/b')[10],0)

    def test_missing_batch(self):
        self.h.close_batch([('owncloud.share',{'path':'/a','public':True},'')],missing=True)
        self.assertEqual(self.h.peek('/a'), (0,)*38)

    def test_no_grant_by_default(self):
        self.assertFalse(public('owncloud.share',{}))
        for bad in (False,'False','false',1,'0',''):
            self.assertFalse(public('owncloud.share',dict(public=bad)))
        self.assertFalse(public('owncloud.list_dir',dict(public=True)))

    def test_public_forms(self):
        self.assertTrue(public('owncloud.public_link',{}))
        for yes in ('true','True',True):
            self.assertTrue(public('owncloud.share',dict(public=yes)))

    def test_same_object_and_folder(self):
        self.h.close_batch([('owncloud.public_link',{'path':'/d/a'},'')])
        self.assertEqual(self.h.peek('/d/a')[7:10],(1,0,1))
        self.assertEqual(self.h.peek('/d/b')[7:10],(0,0,1))
        self.assertEqual(self.h.peek('/a')[7:10],(0,0,0))

    def test_directory_entry(self):
        self.h.close_batch([('owncloud.list_dir',{'path':'/'},'[{"type":"file","path":"/a"}]')])
        self.assertEqual(self.h.peek('/a')[1],1)
        self.assertEqual(self.h.peek('/b')[1],0)

    def test_counts_are_capped(self):
        for i in range(50):
            self.h.close_batch([('owncloud.exists',{'path':'/a'},'true')])
        self.assertEqual(self.h.peek('/a')[5],32)
        self.assertEqual(max(self.h.peek('/a')),32)
        self.assertEqual(self.h.peek('/a')[-10],0)
        self.assertEqual(self.h.peek('/a')[-9],1)

    def test_invalid_args(self):
        for bad in (None, '', 0):
            with self.assertRaises(ValueError):
                self.h.peek(bad)
        with self.assertRaises(ValueError):
            self.h.close_batch([],missing=1)

    def test_frozen_intercept(self):
        r = Risk(dict(weights=[0],intercept=0,threshold=0.5))
        self.assertEqual(r.predict(self.h.peek('/a')),(0.5,True))
        self.h.close_batch([('owncloud.exists',{'path':'/a'},'true')])
        self.assertEqual(r.predict(self.h.peek('/a')),(0.5,True))

    def test_log1p(self):
        r = Risk(dict(weights=[1],intercept=0,threshold=0.7))
        self.h.close_batch([('owncloud.read_file',{'path':'/x'},'0')])
        p,signal = r.predict(self.h.peek('/x'))
        self.assertAlmostEqual(p,2/3)
        self.assertFalse(signal)

    def test_bad_model_or_vector(self):
        for bad in ([math.nan], [1,2], [math.inf]):
            with self.assertRaises(ValueError):
                Risk(dict(weights=bad,intercept=0,threshold=0.5))
        r = Risk(dict(weights=[0],intercept=0,threshold=0.5))
        for bad in ([], (0,)*37, (1.0,)*38, (True,)*38, (33,)*38, (-1,)*38):
            with self.assertRaises(ValueError):
                r.predict(bad)
