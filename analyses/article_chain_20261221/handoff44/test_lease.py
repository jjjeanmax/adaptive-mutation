import unittest

from lease import SingleUse


class Worker:
    def __init__(self, status=None):
        self.status = status

    def poll(self):
        return self.status


class Checks(unittest.TestCase):
    def setUp(self):
        self.worker = Worker()
        self.lease = SingleUse(('owner',),'task',('command',1),self.worker)
        self.row = dict(binding=['owner'],task_id='task',decision_sha256='pin',
                        automatic_defender_action_authorized=False,checked_ns=13,
                        valid_until_ns=19,tick_ns=10,deadline_ns=7,reason='retained',phases=['q0'])

    def verify(self, use, witness=('command',1), tick=14, **row):
        return self.lease.verify(dict(self.row,**row),'pin',witness,use,lambda:tick)[0]

    def test_worker(self):
        self.assertTrue(self.verify(self.worker))
        self.assertFalse(self.verify(Worker()))
        self.assertFalse(self.verify(None))
        self.worker.status = 0
        self.assertFalse(self.verify(self.worker))

    def test_row_binding(self):
        self.assertFalse(self.verify(self.worker,('command',2)))
        for change in (dict(task_id='peer'),dict(binding=['peer']),dict(decision_sha256='peer'),
                       dict(reason='support_changed'),dict(phases=['q0','q3'])):
            self.assertFalse(self.verify(self.worker,**change))

    def test_deadlines(self):
        self.assertTrue(self.verify(self.worker,tick=17))
        self.assertFalse(self.verify(self.worker,tick=18))
        self.assertFalse(self.verify(self.worker,tick=13,valid_until_ns=13))
