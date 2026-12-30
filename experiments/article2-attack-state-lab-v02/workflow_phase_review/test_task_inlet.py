"""Software checks on invented records. No measurement of protection."""
import unittest
from dataclasses import replace
from .test_task_pickup import POLICY, events, observer, intake, t
from .task_pickup import Inlet

P = replace(POLICY, inlet='peer')


def facts(phase):
    batch, b, w = events(phase)
    call, = t.find(batch, 'client')['items']
    peer = Inlet(call['id'], w.rows[0].process, b.asof)
    return batch, b, w, replace(w, asof=t.find(batch, 'client')['asof_ns'], rows=(peer,))


def answer(batch, b, w, *ins):
    o = observer(P)
    intake(o, batch, b, w)
    for i, snap in enumerate(ins):
        o.receive_pickup('peer'+str(i), 'peer', snap, 9)
    return o.decide(10)


class TestInlet(unittest.TestCase):
    def test_isolated_peer(self):
        for ph in t.PHASES:
            batch, b, w, msg = facts(ph)
            p, = msg.rows
            good = answer(batch, b, w, msg)
            self.assertEqual(good['phases'], [ph])
            self.assertEqual(good['inlet_status'], 'matched')
            self.assertIn('peer0', good['evidence_ids'])
            self.assertFalse(good['automatic_defender_action_authorized'])
            for bad in [(), (msg, msg), (replace(msg, complete=False),),
                        (replace(msg, asof=8),), (replace(msg, version=2),),
                        (replace(msg, token='other'),), (replace(msg, rows=(p,p)),),
                        (replace(msg,rows=()),), (replace(msg,rows=(replace(p,observed=1),)),),
                        (replace(msg,rows=(replace(p,process='foreign'),)),),
                        (replace(msg,rows=(replace(p,call='wrong'),)),)]:
                self.assertEqual(answer(batch,b,w,*bad)['phases'], ['q0','q3' if ph=='q0' else ph])

    def test_coherent_crossed_pickup(self):
        for ph in t.PHASES:
            batch, b, w, m = facts(ph)
            other = replace(w.rows[0],slot=b.rows[1].slot, process='proc1')
            crossed = replace(w, rows=(other,))
            self.assertIn(ph,answer(batch,b,crossed,m)['phases'])
            wrong = replace(m, rows=(replace(m.rows[0], process='proc1'),))
            # The common fault remains indistinguishable from a genuine second job.
            self.assertNotIn(ph,answer(batch,b,crossed,wrong)['phases'])

    def test_causality(self):
        batch, b, w, msg = facts('q5')
        self.assertEqual(answer(batch,b,w,replace(msg,rows=(
            replace(msg.rows[0],observed=6),)))['phases'],['q0','q5'])
        o = observer(P)
        intake(o,batch,b,w)
        o.receive_pickup('in','peer',msg,10)
        self.assertEqual(o.decide(10)['phases'],['q0','q5'])
        self.assertEqual(o.decide(11)['phases'],['q5'])
        o.receive_pickup('in2','peer',msg,11)
        self.assertEqual(o.decide(12)['phases'],['q0','q5'])

    def test_source_registration(self):
        for source in ('owner', ' Worker ', 'broker', ''):
            with self.assertRaises(ValueError):
                observer(replace(P, inlet=source))
        batch,b,w,msg = facts('q1')
        with self.assertRaises(ValueError):
            observer(P).receive_pickup('bad','peer',w,9)
        with self.assertRaises(ValueError):
            observer(P).receive_pickup('bad','peer',replace(msg,rows=(
                replace(msg.rows[0],observed=8),)),9)
