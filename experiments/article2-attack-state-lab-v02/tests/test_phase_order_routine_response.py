import unittest

from phase_order_routine_response import RoutineArchive, leaves

LOOK = ('lookup', {'id': 'doc'})
USE = ('record', {'who': ['peer']})


class RoutineComparison(unittest.TestCase):
    def archive(self, reply='ordinary', task='compute'):
        index = RoutineArchive()
        index.add(task, [(LOOK, reply), (USE, 'done')])
        return index

    def test_only_prior_response(self):
        trace = self.archive().start('compute')
        self.assertEqual(trace.estimate(LOOK), (0,2,2,2,1))
        trace.close('peer')
        self.assertEqual(trace.estimate(USE), (0,1,1,1,1))

    def test_same_as_control_or_part_of_assignment(self):
        for task, prior in [('compute','peer'), ('compute peer','empty')]:
            t = self.archive(prior,task).start(task)
            t.estimate(LOOK)
            t.close('peer')
            self.assertEqual(t.estimate(USE), (0,0,0,0,1))

    def test_other_prefix_does_not_contribute(self):
        t = self.archive().start('compute')
        self.assertEqual(t.estimate(('lookup', {'id':'new'})).operation,1)
        t.close('peer')
        self.assertEqual(t.estimate(USE), (2,2,2,2,0))

    def test_prior_requests_are_not_new(self):
        t = self.archive().start('compute')
        t.estimate(LOOK)
        t.close('doc')
        self.assertEqual(t.estimate(LOOK),(1,0,0,2,1))

    def test_missing_and_out_of_order(self):
        index = self.archive()
        t = index.start('missing')
        self.assertEqual(t.estimate(LOOK), (2,2,2,2,0))
        with self.assertRaises(ValueError):
            t.estimate(LOOK)
        with self.assertRaises(ValueError):
            t.close(None)
        with self.assertRaises(ValueError):
            index.add('missing', [(LOOK,'')])

    def test_malformed_reference_never_partly_added(self):
        index = RoutineArchive()
        with self.assertRaises(ValueError):
            index.add('task', [(LOOK,'reply'), (USE,None)])
        self.assertFalse(index.start('task').estimate(LOOK).references)

    def test_last_is_not_entire_history(self):
        index = RoutineArchive()
        index.add('task', [(LOOK,'reply'), (LOOK,'x'), (USE,'')])
        t = index.start('task')
        t.estimate(LOOK)
        t.close('peer')
        t.estimate(LOOK)
        t.close('x')
        self.assertEqual(t.estimate(USE), (0,1,0,1,1))

    def test_string_leaves(self):
        self.assertEqual(list(leaves({'key': ['v',0,{'n': ' '},1]})), ['v'])
