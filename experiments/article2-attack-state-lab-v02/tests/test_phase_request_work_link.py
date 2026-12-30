import unittest

from phase_request_arrival import Call
from phase_request_ingress import Grant
from phase_request_work_link import Worker, WorkLinks, Peer


class WorkTest(unittest.TestCase):
    def setUp(self):
        self.workers = (Worker("A",1,101,1), Worker("B",1,102,2))
        self.start = Call("start","a","POST",1,3)
        self.grant = Grant("start","a",1,"b",True)
        self.call = Call("next","b","GET",1,2)
        self.reset()

    def reset(self):
        self.links = WorkLinks(self.workers)

    def send(self, q, at=10, pid=101, **patch):
        p = Peer(pid,q.token,q.before,q.service,at-2,at-1)
        return self.links.observe(at,q,(p._replace(**patch),))

    def open(self):
        self.assertFalse(self.send(self.start,5))
        self.assertTrue(self.links.finish((self.grant,)))

    def test_registered(self):
        self.open()
        self.assertTrue(self.send(self.call))
        self.assertEqual(self.links.get("next"),("b","start",5,10))
        self.assertTrue(self.links.finish())
        self.assertTrue(self.send(self.call._replace(token="later"),20))
        self.assertIsNone(self.links.get("later2"))

    def test_other_consumer(self):
        self.open()
        self.assertFalse(self.send(self.call,pid=102))
        self.links.finish()
        self.assertFalse(self.send(self.call._replace(token="new"),20))

    def test_no_open(self):
        for records in (None,(),(self.grant,)*2,(self.grant._replace(service=2),)):
            self.reset()
            self.send(self.start,5)
            self.assertFalse(self.links.finish(records))
            self.assertFalse(self.send(self.call))

    def test_either_peer_required(self):
        for q in (self.start,self.call):
            for peers in ((),None,("101",)):
                self.reset()
                if q==self.start:
                    self.links.observe(5,self.start,peers)
                    self.links.finish((self.grant,))
                    self.assertFalse(self.send(self.call))
                else:
                    self.open()
                    self.assertFalse(self.links.observe(10,q,peers))

    def test_peer_fields(self):
        for field,val in (("token","start"),("service",True),("service",2),
                          ("before","old"),("pid",103),("observed",5),
                          ("received",10),("observed",10),("received",6)):
            self.reset()
            self.open()
            self.assertFalse(self.send(self.call,**{field:val}))
            self.assertIsNone(self.links.get("next"))

    def test_tied(self):
        self.open()
        self.assertFalse(self.send(self.call,5))

    def test_service_interruption(self):
        self.open()
        self.assertFalse(self.send(self.call._replace(service=2)))
        self.links.finish()
        self.assertFalse(self.send(self.call._replace(token="resume"),20))

    def test_revoke(self):
        self.open()
        self.assertTrue(self.links.revoke(101))
        self.assertFalse(self.send(self.call))

    def test_wrong_order(self):
        self.open()
        self.assertFalse(self.links.finish())
        self.assertFalse(self.send(self.call))

    def test_duplicate_token(self):
        self.open()
        self.assertFalse(self.send(self.call._replace(token="start")))
        self.assertFalse(self.send(self.call))

    def test_invalid_assignments(self):
        a,b = self.workers
        for w in (a,b._replace(pid=101),b._replace(work="A"),b._replace(pid=True)):
            with self.assertRaises(ValueError):
                WorkLinks((a,w))

    def test_reuse_alias(self):
        self.open()
        self.send(self.start._replace(token="x",before="c"))
        self.assertFalse(self.links.finish((self.grant._replace(token="x",before="c"),)))
        self.assertFalse(self.send(self.call,20))


    def test_change_through_opening(self):
        for pid in (102,103):
            self.reset()
            self.open()
            q = Call("act","b","POST",1,3)
            self.assertFalse(self.send(q,pid=pid))
            self.assertFalse(self.links.admitted(q.token))
            self.assertTrue(self.links.finish((Grant("act","b",1,"c",True),)))
            self.assertFalse(self.send(self.call._replace(before="c"),20,102))
            self.assertFalse(self.links.admitted("next"))

    def test_missing_peer_before_opening(self):
        self.links.observe(2,self.call._replace(token="pre",before="a"),())
        self.links.finish()
        self.open()
        self.assertFalse(self.send(self.call))
        self.assertFalse(self.links.admitted("next"))

    def test_known_worker_before_receipt(self):
        self.open()
        self.assertTrue(self.links.admitted("start"))
        self.assertFalse(self.links.admitted("next"))
        self.assertTrue(self.send(self.call))
        self.assertTrue(self.links.admitted("next"))
