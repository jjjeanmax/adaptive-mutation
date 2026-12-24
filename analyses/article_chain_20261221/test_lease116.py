"""Only invented task packets. No inference from outcomes or names."""
import unittest
from copy import deepcopy
from test_corroboration106 import stream_row, convert, TICKS
from phase_monitor import STEP, ALL
from phase_lease import LeaseReceiver, LeaseMonitor, RULES
from phase_linked_return import LinkedMonitor
from phase_recheck import RecheckMonitor

S, T = 's'*12, 't'*12


def packet(tick, q=None, rows=(), **kw):
    p = dict(session=S, task=T, tick=tick, final=False, mode='lease',
             source='observed', responses=[list(r) for r in rows], preview=q, returns_available=True)
    p.update(kw)
    return p


def start(mode='fill50', previous=6):
    obj = LeaseReceiver(mode)
    obj.receive(packet(4, rows=[(4, previous, 'observed' if previous<6 else 'competing')]), 4*STEP)
    return obj


class LeaseTests(unittest.TestCase):
    def test_deadline_from_request(self):
        for mode, (_, ttl) in RULES.items():
            obj=start(mode)
            v=obj.receive(packet(5, 2), 5*STEP+1)
            self.assertEqual((v.possible, v.request_ns, v.expires_ns), ((2,),5*STEP,5*STEP+ttl))
            self.assertEqual(obj.current(S,T,v.expires_ns-1), v)
            self.assertEqual(obj.current(S,T,v.expires_ns).possible, ALL)
            self.assertEqual(obj.current(S,T,v.expires_ns).reason, 'preview_expired')

    def test_late_never_replaces(self):
        for mode, (_, ttl) in RULES.items():
            obj=start(mode, 4)
            self.assertEqual(obj.receive(packet(5, 3), 5*STEP+ttl).possible, (4,))

    def test_keep_existing(self):
        for q in range(6):
            obj=start(previous=q)
            self.assertEqual(obj.receive(packet(5, 3),5*STEP+1).request_ns,4*STEP)

    def test_no_reply_is_not_uncertainty(self):
        obj=LeaseReceiver()
        self.assertEqual(obj.receive(packet(4,2),4*STEP).reason,'no_reply')

    def test_never_restore(self):
        obj=start('prefer50',0)
        obj.receive(packet(5,3),5*STEP)
        self.assertEqual(obj.receive(packet(6),6*STEP).reason,'preview_expired')
        self.assertEqual(obj.receive(packet(7,rows=[(5,4,'observed')]),7*STEP).possible,(4,))

    def test_correction_same_or_newer(self):
        for tick in (5,6):
            obj=start('fill100')
            obj.receive(packet(5,3),5*STEP)
            self.assertEqual(obj.receive(packet(6,rows=[(tick,0,'observed')]),6*STEP).possible,(0,))
            self.assertFalse(obj.pending)

    def test_older_never_revives(self):
        obj=LeaseReceiver('prefer100')
        obj.receive(packet(4),4*STEP)
        obj.receive(packet(5,3),5*STEP)
        self.assertEqual(obj.receive(packet(6,rows=[(4,0,'observed')]),6*STEP).possible,(3,))
        self.assertEqual(obj.current(S,T,7*STEP).reason,'preview_expired')

    def test_channel_loss_and_isolation(self):
        obj=start('fill100')
        obj.receive(packet(5,3),5*STEP)
        second='k'*12
        self.assertEqual(obj.receive(packet(4,task=second,rows=[(4,0,'observed')]),4*STEP).possible,(0,))
        self.assertEqual(obj.receive(packet(6,returns_available=False),6*STEP).reason,'returns_unavailable')
        self.assertEqual(obj.current(S,second,6*STEP).possible,(0,))

    def test_gap_and_final(self):
        obj=start('fill100')
        obj.receive(packet(5,3),5*STEP)
        self.assertEqual(obj.receive(packet(7,2),7*STEP).reason,'delivery_gap')
        self.assertFalse(obj.pending)
        self.assertEqual(obj.receive(packet(8,final=True,rows=[(8,1,'observed')]),8*STEP).reason,
                         'observation_ended')
        with self.assertRaises(ValueError):
            obj.receive(packet(9),9*STEP)

    def test_missing_source(self):
        obj=start('fill100')
        obj.receive(packet(5,3),5*STEP)
        v=obj.receive(packet(6,source='missing_source',rows=[(i,6,'missing_source') for i in [5,6]]),6*STEP)
        self.assertEqual(v.reason,'missing_source')
        self.assertFalse(obj.pending)

    def test_bad_packet_rejected_atomically(self):
        obj=start()
        for bad in (packet(5,True), packet(5,4), packet(5,2,returns_available=False),
                    packet(5,3,rows=[(5,0,'observed')]), packet(5,2,source='empty_window'),
                    packet(5,3,final=True),packet(5,3,rows=[(4,3,'observed')]),
                    packet(5,3,truth=2),packet(5,2,returns_available=1)):
            with self.assertRaises(ValueError):
                obj.receive(bad,5*STEP)
        self.assertEqual(obj.receive(packet(5,2),5*STEP).possible,(2,))

    def test_monitor_equivalence(self):
        monitor,base,linked=LeaseMonitor(),RecheckMonitor(),LinkedMonitor()
        obj=LeaseReceiver()
        for t in TICKS:
            for job in 'ab':
                row=convert(stream_row(t,job))
                inp=dict(row,returns=[],returns_available=True)
                m=monitor.update(deepcopy(inp))
                main=base.update(deepcopy(row))
                fast=linked.update(deepcopy(inp))
                self.assertEqual(m['responses'],main['responses'])
                new=[q for i,q,_ in fast['responses'] if i==t and not any(k==t for k,_,_ in main['responses'])]
                self.assertEqual(m['preview'],new[0] if new else None)
                obj.receive(m,t*STEP)
        self.assertFalse(obj.pending)


if __name__=='__main__':
    unittest.main()
