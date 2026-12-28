import unittest

from phase_request_document_version import Delivery,observe


class DocumentVersion(unittest.TestCase):
    def setUp(self):
        self.old = Delivery('doc',5,'GET',200,57,'old')
        self.new = self.old._replace(time=45,version='new')

    def check_versions(self,*items):
        return observe('doc','old','new',1,10,20,30,50,tuple(items))

    def test_delivery_is_not_use(self):
        e = self.check_versions(self.old,self.new)
        self.assertEqual((e.prior,e.visible,e.direct,e.retained),(1,2,2,3))
        self.assertEqual(e,self.check_versions(self.new,self.old))

    def test_unmatched_and_empty(self):
        for v in (dict(resource='another'),dict(verb='HEAD'),dict(status=304),dict(length=0),
                  dict(version='other'),dict(time=30),dict(time=50),dict(time=52)):
            e = self.check_versions(self.old,self.new._replace(**v))
            self.assertEqual((e.visible,e.count,e.direct,e.retained),(0,0,3,3))

    def test_duplicate_and_conflict(self):
        self.assertEqual(self.check_versions(self.new,self.new).direct,2)
        self.assertEqual(self.check_versions(self.new,self.new).count,2)
        self.assertEqual(self.check_versions(self.new,self.old._replace(time=41)).direct,3)

    def test_invalid_times(self):
        with self.assertRaises(ValueError):
            observe('doc','v1','v2',0,10,10,30,50,())
        with self.assertRaises(ValueError):
            observe('doc','v1','v1',0,10,20,30,50,())
