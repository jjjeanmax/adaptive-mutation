"""Воспроизведение и отрицательные проверки 247Б без запуска оценивателя."""
import json
import unittest
import ordinary247b as q


class Corpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads(q.DEST.read_bytes())

    def test_exact(self):
        raw=q.pack(q.generate())
        self.assertEqual(raw,q.DEST.read_bytes().replace(b'\r\n',b'\n'))
        self.assertLess(len(raw),350000)
        self.assertEqual(len(set(self.data['proof'].values())),3)

    def test_inputs(self):
        self.assertEqual(len(self.data['runs']),320)
        counts=q.Counter()
        for row in self.data['runs']:
            self.assertEqual(set(row),{'family','events'})
            self.assertIn(row['family'],q.FAMILIES)
            version=0
            origin=None
            for method,service,kind,status,score in row['events']:
                self.assertIn(service,(0,1))
                self.assertEqual(status,200)
                self.assertIs(score,kind in q.READS)
                self.assertEqual(method,'GET' if score else 'POST')
                counts['events']+=1
                if kind==q.OPEN:
                    version+=1
                    origin=service
                else:
                    self.assertGreater(version,0)
                    self.assertEqual(service,1-origin if kind==q.READ_COPY else origin)
                if score:
                    counts['read']+=1
                    if version>1:
                        counts['renewed']+=1
                        if row['family']=='catalog':
                            counts['repeat_catalog']+=1
                            self.assertEqual(kind,q.CATALOG)
            self.assertIn(version,q.CYCLES)
        self.assertEqual(counts,dict(events=12660,read=8880,renewed=6512,repeat_catalog=792))

    def test_equivalent_input(self):
        a,b=(q.authorize(i,'mixed',2,5,0) for i in [1,2])
        h,r,_=q.perform(a)
        g,s,_=q.perform(b)
        self.assertNotEqual(r.total,s.total)
        self.assertEqual(q.events(h),q.events(g))

    def setUp(self):
        self.order=q.authorize(17,'alternate',4,3,2)
        self.history,self.receiver,self.archive=q.perform(self.order)

    def check_rejected(self):
        with self.assertRaises(ValueError):
            q.verify(self.order,self.history,self.receiver,self.archive)

    def test_approval_substitution(self):
        self.order=q.authorize(17,'alternate',4,3,1)
        self.check_rejected()

    def test_wrong_version(self):
        self.history[2]=self.history[2]._replace(ticket=0)
        self.check_rejected()

    def test_wrong_read(self):
        row=self.history[2]
        self.history[2]=row._replace(values=tuple(reversed(row.values)))
        self.check_rejected()

    def test_out_of_order(self):
        self.history[1],self.history[2]=self.history[2],self.history[1]
        self.check_rejected()

    def test_wrong_output(self):
        self.receiver.total+=1
        self.check_rejected()

    def test_missing_copy(self):
        self.archive.popitem()
        self.check_rejected()


if __name__=='__main__':
    unittest.main()
