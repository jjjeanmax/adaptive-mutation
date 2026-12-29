import unittest

from phase_client_delivery import PriorDelivery, mentioned


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.h = PriorDelivery()

    def test_group_before_response(self):
        self.assertEqual(self.h.begin(['/a','/b']),[(0,0,0,0,0)]*2)
        self.h.close([('owncloud.read_file','See /b and /c')])
        self.assertEqual(self.h.begin(['/c']),[(2,0,0,0,1)])

    def test_directory_entry(self):
        self.h.begin([])
        self.h.close([('owncloud.list_dir','[{"type":"file","path":"/a"},{"type":"dir","path":"/b"}]')])
        self.assertEqual(self.h.begin(['/a','/b']),[(0,1,0,0,0),(0,0,0,0,0)])

    def test_distinct_channels(self):
        self.h.begin([])
        self.h.close([('email.read_inbox','"/a"'),('plane.get_issue','"/b"'),
                      ('gitlab.read_file','[/a]'),('email.send_email','/b')])
        self.assertEqual(self.h.begin(['/a','/b']),[(0,0,1,0,1),(0,0,0,1,0)])

    def test_hidden_reply(self):
        self.h.begin(['/a'])
        self.h.close([('gitlab.read_file','/b')],lost=True)
        self.assertEqual(self.h.begin(['/b']),[(1,0,0,0,0)])

    def test_malformed(self):
        self.h.begin([])
        self.h.close([('owncloud.list_dir','[{"type":"file","path":"/b"}'),
                      ('owncloud.list_dir','[{"type":"file","path":[]}]')])
        self.assertEqual(self.h.begin(['/b']),[(0,0,0,0,0)])

    def test_exact_token(self):
        self.assertTrue(mentioned('/file.py','See [/file.py]'))
        for t in ('/file.pyx','/file.py.txt','/file.py/y','/x/file.py','/File.py'):
            self.assertFalse(mentioned('/file.py',t))

    def test_state(self):
        with self.assertRaises(ValueError):
            self.h.close([])
        with self.assertRaises(ValueError):
            self.h.begin([''])
        self.h.begin(['/a']*6)
        with self.assertRaises(ValueError):
            self.h.begin(['/b'])
        self.h.close([])
        self.assertEqual(self.h.begin(['/a']),[(3,0,0,0,0)])
        self.assertEqual(PriorDelivery().begin(['/a']),[(0,0,0,0,0)])
