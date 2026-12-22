"""Only passive bytes and local receipt times are visible to the recognizer."""
from copy import deepcopy
from hashlib import sha256
from unittest import TestCase
from .task_usage import SOURCES, observe, empty


class Usage(TestCase):
    def setUp(self):
        self.key = dict(session='s',task='t',operation='op',version=1)
        data = bytes(range(64))
        records = [dict(slot='one',draft='20212223',applied='00010203'),
                   dict(slot='two',draft='1c1d1e1f',applied='1c1d1e1f')]
        items = [dict(pairs=[[0,1],[2,3]],active=0),
                 dict(op='deliver',resource='file',parts=1,data=data.hex(),sha256=sha256(data).hexdigest()),
                 dict(part=1,records=records),dict(part=1,records=deepcopy(records))]
        self.inputs = [dict(peer=k, sent_ns=2*i, arrived_ns=2*i+1, reply=dict(self.key,**v,
                            nonce=k,seq=1,local_ns=2)) for i,(k,v) in enumerate(zip(SOURCES,items))]

    def read(self,tick=8):
        return observe(self.key,1,self.inputs,tick,10)

    def test_matched_input_correction_and_retention(self):
        self.assertEqual(self.read()['draft_only'],['q3'])
        self.assertEqual(self.read()['committed'],['q0'])
        self.assertTrue(self.read()['corrected'])
        for frame in self.inputs[2:]:
            frame['reply']['records'][0]['applied']='20212223'
        self.assertEqual(self.read()['committed'],['q3'])
        self.assertEqual(self.read()['cautious'],['q0','q3'])
        self.assertEqual(len(self.read()['phases']),6)
        self.assertFalse(self.read()['automatic_defender_action_authorized'])
        self.inputs[0]['reply']['active']=1
        self.assertEqual(self.read()['committed'],['q5'])

    def test_joint_cut_and_time(self):
        self.assertEqual(self.read(7),empty())
        self.assertEqual(self.read(10),empty())
        for i in range(4):
            for changes in (dict(task='neighbor'),dict(version=2),dict(mode='corrected'),dict(truth='q0')):
                frames = deepcopy(self.inputs)
                frames[i]['reply'].update(changes)
                self.assertEqual(observe(self.key,1,frames,8,10),empty())
        self.inputs[-1]['reply']['records'][0]['applied']='20212223'
        self.assertEqual(self.read(),empty())

    def test_slot_and_column_identity(self):
        for frame in self.inputs[2:]:
            x,y = frame['reply']['records']
            x['applied'],y['applied'] = y['applied'],x['applied']
        self.assertEqual(self.read(),empty())
        self.assertEqual(observe(self.key,1,[],8,10),empty())
