import unittest

from phase_request_partial_start import PartialStart


class History:
    def __init__(self):
        self.events = []

    def issue(self, number, method, op):
        self.events.append((number, method, op))
        return 1 << (len(self.events)//2)

    def finish(self, value):
        self.events.append(value)


class Model:
    def __init__(self):
        self.lines = []

    def stream(self):
        self.lines.append(History())
        return self.lines[-1]


class StartTest(unittest.TestCase):
    def setUp(self):
        self.model = Model()
        self.s = PartialStart(self.model)
        self.a, self.b = self.model.lines

    def test_isolation_and_gaps(self):
        self.assertEqual(self.s.compare(1, 'POST', 'O', primary=False), (None,1,1))
        self.s.finish()
        self.assertEqual(self.s.compare(4, 'GET', 'G', primary=True), (1,2,1))
        self.s.finish(200)
        self.assertEqual(self.a.events, [(4,'GET','G'),200])
        self.assertEqual(self.b.events, [(1,'POST','O'),None,(4,'GET','G'),200])

    def test_start_method_only(self):
        self.assertEqual(self.s.issue(2,'GET',None,primary=False),1)
        self.s.finish()
        self.assertEqual(self.b.events,[(2,'GET',None),None])
        self.assertEqual(self.a.events,[])

    def test_no_result_for_start(self):
        self.s.issue(0,'GET','C',primary=False)
        with self.assertRaises(ValueError):
            self.s.finish(200)
        with self.assertRaises(ValueError):
            self.s.issue(1,'POST','H',primary=True)
        self.s.finish()
        with self.assertRaises(ValueError):
            self.s.finish()
        self.assertEqual(self.b.events,[(0,'GET','C'),None])

    def test_provenance(self):
        for args in [(-1,'GET','C',True),(1,'POST','C',True),(0,'GET',None,1)]:
            with self.assertRaises(ValueError):
                self.s.issue(*args[:3],primary=args[3])
        self.assertEqual(self.a.events+self.b.events,[])
        self.s.issue(4,'GET','C',primary=True)
        self.s.finish(409)
        with self.assertRaises(ValueError):
            self.s.issue(4,'GET',None,primary=False)

    def test_disallow_shared_state(self):
        self.model.stream = lambda: self.a
        with self.assertRaises(ValueError):
            PartialStart(self.model)


if __name__ == '__main__':
    unittest.main()
