from copy import deepcopy
import unittest
from unittest.mock import patch

import audit


class Replay(unittest.TestCase):
    def setUp(self):
        self.data = audit.load()

    def reject(self):
        with patch.object(audit,'load',return_value=self.data):
            with self.assertRaises(ValueError):
                audit.audit()

    def test_swapped_reference(self):
        workers = self.data[2][0]['workers']
        x,y = workers.values()
        x['use'],y['use'] = y['use'],x['use']
        self.reject()

    def test_wrong_recipient_confirmation(self):
        self.data[3][0]['accepted'] += 1
        self.reject()

    def test_sql_tampering(self):
        tx = next(iter(self.data[1][0]['prefix']['work']))
        self.data[4][tx] = ('another',None,None)
        self.reject()

    def test_premature_processing(self):
        row = self.data[1][0]
        row['tick']=row['prefix']['cut']
        self.reject()

    def test_sender_ignores_declared_task(self):
        for row in self.data[1]:
            frame=deepcopy(row['prefix'])
            for item in frame['work'].values():
                item.pop('declared')
            replay=audit.estimate(frame,'sender',row['tick'])
            self.assertEqual(row['delivered']['sender']['answer'],replay)

    def test_sender_uses_only_visible_evidence(self):
        frame=self.data[1][0]['prefix']
        for op in frame['messages']:
            if op['step']=='use':
                op['received_ns']=self.data[1][0]['tick']
        result=audit.estimate(frame,'sender',self.data[1][0]['tick'])
        self.assertTrue(all(x['identity']=='incomplete' and x['phases']==list(audit.PHASES)
                            for x in result.values()))
