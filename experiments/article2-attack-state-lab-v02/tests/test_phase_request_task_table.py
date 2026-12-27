import unittest

from phase_request_task_table import RequestTable, Task, UNKNOWN, GAP, WIDTH


def model(index=2,cut=1):
    return dict(phase=[[index,cut,1,2],[-1,1000000,0,0,0,0,0],[-1,0,0,0,0,0,1000000]],
                owner=[[-1,500000,500000]],threshold=50,cuts=[50]*6,
                lookup=[63]+[1]*6)


class Table(unittest.TestCase):
    def setUp(self):
        self.table = RequestTable(model())
        self.job = Task('s','task',2)
        self.book = self.table.prepare(self.job,1,10,((0,1,1),))

    def test_expiry(self):
        self.assertEqual(self.table.select(self.book,self.job,1,10+GAP,'GET',0,1),(32,32))
        self.assertEqual(self.table.select(self.book,self.job,1,11+GAP,'GET',0,1),(1,1))
        hidden = self.table.prepare(self.job,1,10,None)
        self.assertEqual(self.table.select(hidden,self.job,1,11+GAP,'GET',0,1),UNKNOWN)

    def test_binding_and_operation(self):
        args = [self.book,self.job,1,11,'GET',0,1]
        for k,value in ((1,self.job._replace(generation=1)),(2,2),(3,10),(4,'OTHER'),
                        (5,3),(6,7),(2,True),(1,self.job._replace(task='other'))):
            msg = list(args)
            msg[k] = value
            self.assertEqual(self.table.select(*msg),UNKNOWN)
        self.assertEqual(RequestTable(model()).select(*args),UNKNOWN)

    def test_feature_branches(self):
        for index in range(WIDTH):
            for cut in (-1,1,5,11):
                table = RequestTable(model(index,cut))
                for hist in ((),((0,1,1),),((1,2,2),)*7+((1,0,7),(0,1,24))):
                    direct = tuple(table.direct.prepare(hist,3).values())
                    self.assertEqual(table.expand(hist),direct,(index,cut,hist))

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            RequestTable(model(),services=0)
        with self.assertRaises(ValueError):
            self.table.prepare(self.job,-1,0,())


if __name__=='__main__':
    unittest.main()
