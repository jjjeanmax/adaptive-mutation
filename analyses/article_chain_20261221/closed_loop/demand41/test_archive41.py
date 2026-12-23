from copy import deepcopy
from unittest import TestCase

from config41 import HERE41, wire
from effects41 import contribution, probe, value
from verify41 import SEALS, digest, read, replay, trace


class Recorded(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions,cls.tables,cls.history = read(HERE41/'observed',SEALS['observed'])
        cls.rows = replay(cls.sessions,cls.tables,cls.history)
        cls.i = next(i for i,s in enumerate(cls.sessions) if s[0][2]=='clean')

    def attempt(self,field):
        spec,msgs,refs,acks = deepcopy(self.sessions[self.i])
        msg,ref,ack = msgs[0],refs[0],acks[0]
        rows = deepcopy(self.rows[4*self.i:4*self.i+2])
        tx = rows[0]['key'][3]
        history = self.history.copy()
        doc,total,cell,ticket,t = history[tx]
        msg_in = msg['demand']['input']
        if field=='premature':
            t = ack['demand']['applied']
        elif field=='late':
            doc = dict(doc,opened=msg['tick'])
        elif field=='payload':
            total += 1
        elif field=='switch':
            cell, = set(doc['slots'])-{cell}
        elif field=='foreign':
            msg_in['requests'].reverse()
        elif field=='label':
            msg_in['requests'][0]['label'] = rows[0]['use']
        elif field=='prior':
            msg_in['prior'][0] = ['q0','q1']
        elif field=='response':
            msg['demand']['output']['results'][0]['demand'] = []
            ack['demand']['sha'] = digest(wire(msg['demand']['output']))
        history[tx] = (doc,total,cell,ticket,t)
        trace(spec[2],msg,ref,ack,rows,self.tables,history)

    def test_timing_and_counterfactual(self):
        self.attempt(None)
        for field in ('premature','late','payload','switch'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.attempt(field)

    def test_off_path_input(self):
        for field in ('foreign','label','prior','response'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.attempt(field)

    def test_exercised_fields(self):
        for i,payload in enumerate((['alpha'],[True],['match','alpha'],
                                    ['peer','tx','store'],['copy','record']),1):
            raw = 't'*20+wire(['tx',payload]).decode()
            self.assertEqual(probe(raw),(i,value(raw)))
        with self.assertRaises(ValueError):
            contribution('t'*20+wire(['tx',[1]]).decode())
