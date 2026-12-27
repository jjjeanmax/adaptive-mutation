import unittest

from phase_request_order_bands import (ALL, COUNT, LENGTH, OrderHistory, OrderPhase,
                                       PAD, WIDTH, ordered, project, unordered)
from phase_request_handler_history import signature
from phase_request_two_lines import GAP
from phase_request_task_intake import Intake, Receipt, Task, TaskStream


def stub(mode='ordered'):
    return OrderPhase(dict(mode=mode,length=LENGTH,threshold=80,
                          phase=[[WIDTH+2,5,1,2],[-1,1000000,0,0,0,0,0],
                                 [-1,0,0,0,0,0,1000000]],
                          owner=[[-1,500000,500000]]))


def row(k,service=1):
    return (0,1,service*COUNT+k)


class OrderedBands(unittest.TestCase):
    def test_short_prefix_unchanged(self):
        for size in (0,1,4,5,12,24,48):
            h = tuple(row(i%COUNT) for i in range(size))
            base = signature(h,'GET',1,1)
            x = ordered(h,'GET',1,1)
            self.assertEqual(len(x),LENGTH)
            self.assertEqual(x[:WIDTH],base)
            self.assertEqual(unordered(x)[:WIDTH],base)
            for i in range(4,48):
                offset = WIDTH+4*(i-4)
                self.assertEqual(x[offset:offset+4],PAD if i>=size else (0,1,(size-1-i)%COUNT,1))

    def test_order_and_matched_control(self):
        head = (row(3),)*4
        x,y = [(row(a),row(b))+head for a,b in [(1,5),(5,1)]]
        a,b = [ordered(z,'GET',1,1) for z in (x,y)]
        self.assertEqual(a[:WIDTH],b[:WIDTH])
        self.assertNotEqual(a,b)
        self.assertEqual(unordered(a),unordered(b))
        self.assertNotEqual(stub().infer(x,'GET',1,1),stub().infer(y,'GET',1,1))
        self.assertEqual(stub('bag').infer(x,'GET',1,1),stub('bag').infer(y,'GET',1,1))

    def test_no_swaps_across_ranges(self):
        for edge in (12,24):
            x = ordered((row(5),)+(row(2),)*edge,'GET',1,1)
            y = ordered((row(2),row(5))+(row(2),)*(edge-1),'GET',1,1)
            self.assertNotEqual(unordered(x),unordered(y))

    def test_missing_is_not_padding(self):
        x = ordered(((0,0,COUNT),)+(row(3),)*4,'GET',1,1)
        self.assertEqual(x[WIDTH:WIDTH+4],(0,0,0,1))
        self.assertEqual(x[WIDTH+4:WIDTH+8],PAD)

    def test_only_service_equality_matters(self):
        make = lambda name: ordered(tuple(row(k%COUNT,name+k%2) for k in range(48)),
                                   'POST',name,1)
        self.assertEqual(make(0),make(817322))

    def test_reversed_lanes_and_older_gap(self):
        def simulate(index):
            tracker = OrderHistory()
            for i in range(12):
                tracker.begin(2*i,'GET',0,2)
                tracker.closed(200)
                tracker.returned(2*i+1,index,200)
            result = tracker.begin(24,'GET',0,3)
            tracker.closed(200)
            tracker.returned(25,index,200)
            reset = tracker.begin(25+GAP,'GET',0,3)
            short = ordered((),'GET',0,3)
            self.assertEqual(reset,{(short,short)})
            return result
        self.assertEqual(simulate(0),{x[::-1] for x in simulate(1)})

    def test_no_vote_from_corrupt_order(self):
        for form in ('ordered','bag'):
            scorer = stub(form)
            self.assertEqual(scorer.begin(8,'GET',1,0),(ALL,ALL))
            self.assertEqual(scorer.begin(9,'GET',1,2),(ALL,ALL))
            self.assertEqual(scorer.begin(10,'POST',1,1),(ALL,ALL))
            self.assertEqual(scorer.infer(None,'GET',1,1),(ALL,ALL))
        with self.assertRaises(ValueError):
            project(set(),'other')

    def test_usable_by_task_stream_before_result(self):
        task = Task('s','task',1)
        def run(last):
            st = TaskStream(stub(),'s')
            self.assertTrue(st.start(task))
            answers = []
            for n in range(6):
                key = str(n)
                receipt = Receipt(key,task,n)
                req = Intake(key,'GET',0,5 if n==0 else 1,receipt,receipt)
                answers.append(st.issue(n,(req,))[0])
                self.assertTrue(st.finish(key,task,last if n==5 else 200))
                self.assertTrue(st.close())
            return answers
        self.assertEqual(run(200),run(None))
        self.assertEqual(run(404)[-1],(32,32))


if __name__=='__main__':
    unittest.main()
