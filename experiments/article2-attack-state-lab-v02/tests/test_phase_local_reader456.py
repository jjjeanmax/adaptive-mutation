from unittest import TestCase
from phase_local_reader456 import LocalTable, ReadContext
from phase_request_graph402 import OPS


class TestLocalReader(TestCase):
    def setUp(self):
        self.owner = object()
        self.calls = []
        def issue(h,op):
            self.calls.append((h,op))
            return (len(h),op)
        self.table = LocalTable(issue,[(),(),(('G',200),)])

    def test_static(self):
        self.assertEqual(len(self.calls),2*len(OPS))
        for op in OPS:
            x = ReadContext(self.owner,0,(),op)
            self.assertEqual(x.claim(self.table,self.owner,0,op),(0,op))
            self.assertIsNone(x.claim(self.table,self.owner,0,op))
        self.assertEqual(len(self.calls),2*len(OPS))
        with self.assertRaises(TypeError):
            self.table.rows[()]['G'] = (1,)

    def test_missing(self):
        h = (('D',204),)*6
        x = ReadContext(self.owner,13,h,'C')
        self.assertEqual(x.claim(self.table,self.owner,13,'C'),(6,'C'))
        self.assertEqual(self.calls[-1],(h,'C'))
        self.assertNotIn(h,self.table.rows)

    def test_stale(self):
        for owner,rank,op in [(object(),0,'G'),(self.owner,1,'G'),
                              (self.owner,0,'D'),(self.owner,False,'G')]:
            x = ReadContext(self.owner,0,(),'G')
            self.assertIsNone(x.claim(self.table,owner,rank,op))
            self.assertIsNone(x.claim(self.table,self.owner,0,'G'))

    def test_reject(self):
        for rank,h in [(0,(('G',200),)),(1,()),(1,(('G',None),)),(-1,()),(True,())]:
            with self.assertRaises(ValueError):
                ReadContext(self.owner,rank,h,'G')
        with self.assertRaises(ValueError):
            self.table.issue((('G',200.),),'G')
