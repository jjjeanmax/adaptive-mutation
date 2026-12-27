from unittest import TestCase

from phase_request_handler_history import (ALL, SCALE, COUNT, UNKNOWN, DESCRIBE, CATALOG, OPEN,
    FORWARD, READ_REMOTE, UNMAPPED, HandlerPhase, HandlerHistory, handler, selective, signature)
from phase_request_two_lines import GAP, describe


class RequestClasses(TestCase):
    def setUp(self):
        self.model = dict(phase=[[-1,SCALE,0,0,0,0,0]],owner=[[-1,0,SCALE]],
                          threshold=50,cuts=[50]*6,lookup=[ALL]+[1]*(COUNT-1))

    def test_adapter(self):
        self.assertEqual(handler('POST','/session'),OPEN)
        self.assertEqual(handler('POST','/handoff'),FORWARD)
        self.assertEqual(handler('POST','/relay'),FORWARD)
        self.assertEqual(handler('GET','/info'),DESCRIBE)
        self.assertEqual(handler('GET','/'),DESCRIBE)
        self.assertEqual(handler('GET','/items/32'),CATALOG)
        self.assertEqual(handler('GET','/items'),CATALOG)
        self.assertEqual(handler('GET','/relay/485'),READ_REMOTE)
        self.assertEqual(handler('GET','/relay/999'),READ_REMOTE)
        self.assertEqual(handler('GET','/unknown'),UNMAPPED)
        self.assertEqual(handler('GET',None),UNKNOWN)

    def test_key_separation(self):
        f = signature(((0,2,COUNT*90+CATALOG),),'GET',90,DESCRIBE)
        g = signature(((0,2,COUNT*40+CATALOG),),'GET',40,DESCRIBE)
        self.assertEqual(f,g)
        expected = describe(((0,2,90),),'GET',90)
        self.assertEqual(f[:len(expected)],expected)
        self.assertNotEqual(f,signature(((0,2,COUNT*90+OPEN),),'GET',90,DESCRIBE))

    def test_no_context_is_not_benign(self):
        for verb in ('GET','POST'):
            p = HandlerPhase(self.model)
            self.assertEqual(p.begin(1,verb,1,UNKNOWN),(ALL,)*4)
        p = HandlerPhase(self.model)
        p.begin(1,'GET',1,DESCRIBE)
        p.tracker.closed(200)
        p.tracker.returned(2,1,200)
        self.assertEqual(p.begin(3,'GET',1,UNKNOWN),(ALL,)*4)

    def test_known_prior_required_per_line(self):
        p = HandlerPhase(self.model)
        p.begin(1,'GET',1,DESCRIBE)
        p.tracker.closed(200)
        p.begin(2,'GET',2,CATALOG)
        p.tracker.closed(404)
        self.assertTrue(p.tracker.returned(3,1,404))
        self.assertTrue(p.tracker.returned(4,0,200))
        self.assertEqual(p.begin(5,'GET',1,UNKNOWN),(ALL,1,1,1))
        p.tracker.closed(200)
        p.tracker.returned(6,1,200)
        self.assertEqual(p.begin(GAP+7,'GET',1,UNKNOWN),(ALL,)*4)

    def test_delayed_current_status(self):
        p = HandlerHistory()
        opt = p.begin(1,'GET',0,CATALOG)
        self.assertEqual(opt,{(signature((),'GET',0,CATALOG),)*2})
        self.assertFalse(p.begin(2,'GET',0,OPEN))
        self.assertEqual(p.reason,'order')

    def test_ambiguous_alternative(self):
        self.assertEqual(selective((3,900000),[50]*6),ALL)
        self.assertEqual(selective((32,500000),[50]*6),32)
        self.assertEqual(selective((32,500000),[50]*5+[51]),ALL)

    def test_invalid_key_or_class(self):
        for kind in (None,False,COUNT,-1,1.0,{}):
            p = HandlerPhase(self.model)
            self.assertEqual(p.begin(1,'GET',4,kind),(ALL,)*4)
        self.assertRaises(ValueError,HandlerPhase,dict(self.model,lookup=[1]*COUNT))
