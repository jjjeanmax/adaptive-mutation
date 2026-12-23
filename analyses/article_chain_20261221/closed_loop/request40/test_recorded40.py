from copy import deepcopy
from unittest import TestCase

from controls40 import collisions, conservative, cost, substitutions
from policy40 import PHASES
from verify40 import (HERE40, SEALS, digest, read, recorded_sources, replay, verify_exchange,
                      wire, witness)


class Recorded(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions,cls.tables = read(HERE40/'observed',SEALS['observed'])
        cls.rows = replay(cls.sessions,cls.tables)
        cls.i = next(i for i,s in enumerate(cls.sessions) if s[0][2]=='clean')

    def first(self):
        spec,msgs,refs,acks = deepcopy(self.sessions[self.i])
        return spec[2],msgs[0],refs[0],acks[0],deepcopy(self.rows[4*self.i:4*self.i+2])

    def test_hash_at_collection(self):
        self.assertEqual(digest(recorded_sources()['policy40.py']),
                         'f6353ec93f1d0d712af8de1335ec30a87e85eb783a9992bac44395d5f5534e4b')

    def test_full_substitutions(self):
        self.assertEqual(substitutions(self.sessions),{'peer':1200,'previous':1200})

    def test_opposed_answers(self):
        counts = collisions(self.rows)
        self.assertEqual(len(counts),3)
        for group in counts.values():
            self.assertEqual(group,dict(groups=10,best=400,n=800))

    def test_conservative_rule(self):
        self.assertEqual(cost(self.rows),[4400,0,3600,1200,1200])
        for op in range(1,6):
            pair = ['q0','q'+str(op)]
            for code in ('0000','1111','000?','111?'):
                for x in pair:
                    self.assertEqual(conservative(op,code,[x]),pair)
                self.assertEqual(conservative(op,code,list(PHASES)),list(PHASES))

    def test_witness_time_and_writer(self):
        for field in ('written','writer'):
            _,msg,ref,ack,_ = self.first()
            w = ref['witness']
            w['records'][0][field] = msg['tick'] if field=='written' else w['records'][1]['writer']
            with self.assertRaises(ValueError):
                witness(msg,ref,self.tables,ack['final']['applied'])

    def test_order_and_binding_even_with_new_digest(self):
        for field in ('time','ticket','key','digest'):
            mode,msg,ref,ack,rows = self.first()
            f = msg['final']
            a,b = f['events']
            if field=='time':
                b[0] = a[1]
            elif field=='digest':
                ack['final']['sha'] = '0'*64
            else:
                b[2][field] = a[2][field]
            if field!='digest':
                ack['final']['sha'] = digest(wire(f))
            with self.assertRaisesRegex(ValueError,'query order|changed evidence|delivery digest'):
                verify_exchange(mode,msg,ref,ack,rows,self.tables)

    def test_unjustified_skip(self):
        mode,msg,ref,ack,rows = self.first()
        msg['final']['events'][1] = None
        ack['final']['sha'] = digest(wire(msg['final']))
        with self.assertRaisesRegex(ValueError,'unaccounted request'):
            verify_exchange(mode,msg,ref,ack,rows,self.tables)
