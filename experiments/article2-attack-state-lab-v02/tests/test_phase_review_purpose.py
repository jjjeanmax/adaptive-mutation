import unittest

from phase_review_purpose import ALL, Document, Edition, Record, Purpose, infer


ED = Edition(Document('s','task','object'),'2')


def rows(*pairs):
    return tuple(Record(ED,t,t,k) for t,k in ((1,'submit'),*pairs))


def estimate(trigger,log,at=100):
    return infer(ED,trigger,at,log,complete=True)


class TestReview(unittest.TestCase):
    def test_repeat_overrides_approval(self):
        log = rows((4,'approve'),(13,'repeat'))
        self.assertEqual(estimate(14,log),Purpose('check','gate','check','check'))
        self.assertEqual(estimate(13,log).conditional_mask(1),ALL)
        self.assertEqual(estimate(18,log),Purpose('check','gate',None,'gate',True))

    def test_revoke_cannot_revalidate_old_work(self):
        log = rows((4,'approve'),(40,'withdraw'),(65,'approve'))
        self.assertEqual(estimate(4,log,40).conditional_mask(1),1)
        for t in (41,65,66):
            value = estimate(4,log,t)
            self.assertEqual(value.combined,'gate')
            self.assertFalse(value.continuing)
            for mask in range(1,64):
                self.assertEqual(value.conditional_mask(mask),ALL)
        self.assertTrue(estimate(65,log).continuing)

    def test_publication_not_implicit_authority(self):
        log = rows((10,'approve'))
        self.assertEqual(estimate(1,log),Purpose('check','gate','check','check'))
        self.assertIsNone(estimate(9,log).direct)
        self.assertEqual(estimate(9,log).combined,'check')
        self.assertEqual(estimate(10,log,3601).age,'gate')
        self.assertEqual(estimate(10,log,3600).age,'check')
        for bad in [None,True,0,101,-1]:
            self.assertIsNone(estimate(bad,log).combined)

    def test_visibility_by_delivery(self):
        delayed = rows()+(Record(ED,4,50,'approve'),)
        self.assertEqual(estimate(4,delayed,50),estimate(4,rows(),50))
        self.assertEqual(estimate(4,delayed,51).combined,'gate')
        self.assertEqual(estimate(4,delayed,51).conditional_mask(True),ALL)
        self.assertEqual(estimate(4,delayed,51).conditional_mask(65),ALL)

    def test_ties_and_cross_assignment(self):
        for log in (rows((7,'approve'),(7,'block')),rows((6,'repeat'),(7,'approve')),
                    rows((7,'approve'),(7,'approve'))):
            self.assertIsNone(estimate(7,log).combined)
            self.assertIsNone(estimate(7,log).direct)
        for doc in (ED._replace(version='3'), ED._replace(document=Document('s','other','object'))):
            cross = rows()+(Record(doc,6,6,'approve'),)
            self.assertEqual(estimate(7,cross),Purpose())

    def test_gaps_and_malformed(self):
        for log in ((),rows((2,'fake')),rows((3,'submit')),rows((0,'approve')),
                    rows()+(Record(ED,9,4,'approve'),),rows()+(object(),)):
            self.assertEqual(estimate(8,log),Purpose())
        self.assertEqual(infer(ED,5,20,rows((5,'approve')),complete=False),Purpose())
        self.assertEqual(estimate(7,rows((2,'approve'),(6,'block'))).combined,'check')
