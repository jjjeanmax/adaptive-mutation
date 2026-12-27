"""Перепроверка корпуса 247В, отрицательные случаи и порядок поступления."""
import json
import unittest
import ordinary247c as q


class Check(unittest.TestCase):
    def setUp(self):
        self.orders=q.permitted(7,'rolling',5,2)
        self.registered,self.receipts,self.final=q.execute(self.orders,3)

    def rejected(self):
        with self.assertRaises(ValueError):
            q.verify(self.orders,3,self.registered,self.receipts,self.final)

    def test_exact(self):
        raw=q.pack(q.generate())
        self.assertEqual(raw,q.DEST.read_bytes().replace(b'\r\n',b'\n'))
        self.assertEqual(len(set(json.loads(raw)['proof'].values())),4)

    def test_crossed(self):
        seen=set()
        for row in json.loads(q.DEST.read_bytes())['runs']:
            events=row['events']
            length=sum(e[-1] for e in events)//row['cycles']
            spec=row['family'],row['failures'],length,row['cycles']
            self.assertNotIn(spec,seen)
            seen.add(spec)
            expect=([['POST',0,3,409,False]]*row['failures']+
                    [['POST',0,3,200,False]]+[['GET',0,2,200,True]]*length)
            self.assertEqual(events,expect*row['cycles'])
            self.assertEqual(row['readiness'],
                ([False]*row['failures']+[True]+[None]*length)*row['cycles'])
        self.assertEqual(seen,set(q.design()))

    def test_same_object_information_hidden(self):
        runs=json.loads(q.DEST.read_bytes())['runs']
        self.assertEqual(len({q.pack(r['events']) for r in runs}),50)
        self.assertNotEqual(q.permitted(2,'pair',5,1),q.permitted(2,'rolling',5,1))

    def test_reorder_same_sum(self):
        row=self.receipts[4]
        self.receipts[4]=row._replace(values=tuple(reversed(row.values)))
        self.rejected()

    def test_premature(self):
        self.receipts[0]=self.receipts[0]._replace(status=200)
        self.rejected()

    def test_order(self):
        self.receipts[4],self.receipts[5]=self.receipts[5],self.receipts[4]
        self.rejected()

    def test_wrong_cycle(self):
        self.final[-1]=(1,)+self.final[-1][1:]
        self.rejected()

    def test_wrong_sum(self):
        self.final[0]=self.final[0][:-1]+(self.final[0][-1]+1,)
        self.rejected()

    def test_false_period(self):
        self.registered[2]=self.registered[2][:-1]+(True,)
        self.rejected()

    def test_missing(self):
        self.receipts.pop()
        self.rejected()


if __name__=='__main__':
    unittest.main()
