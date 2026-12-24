import unittest

import measure119 as m
from live119 import Combined
from phase_renewal import (Renewal, RenewalMonitor, RenewalReceiver, MODES, reply,
                             UNKNOWN, ALL, STEP, DUE, peak)

IDS = ('s'*12,'t'*12)


def check(r, tick, cur=6, inter=6, top=3, p=650000, ids=IDS, status='observed', final=False):
    return r.decide(ids,tick,cur,inter,top,p,status=status,final=final)


def packet(tick, phase, final=False, status='observed'):
    return dict(session=IDS[0],task=IDS[1],tick=tick,final=final,mode='renew',
                responses=reply(tick,phase,status),source=status)


class TestRenewal(unittest.TestCase):
    def test_strict_majority(self):
        for p,q in ((500000,6),(500001,3)):
            self.assertEqual(check(Renewal(),4,inter=3,p=p),q)

    def test_raw_only(self):
        rule=Renewal()
        self.assertEqual(check(rule,4,3),3)
        self.assertEqual(check(rule,5),3)
        self.assertEqual(check(rule,6),UNKNOWN)
        self.assertEqual(check(rule,7,inter=3),3)
        self.assertEqual(check(rule,8),UNKNOWN)

    def test_scope_and_order(self):
        rule=Renewal()
        check(rule,4,3)
        self.assertEqual(check(rule,4,ids=(IDS[0],'v'*12)),UNKNOWN)
        with self.assertRaises(ValueError):
            check(rule,6)
        self.assertEqual(check(rule,5,inter=1),UNKNOWN)

    def test_observation_gap(self):
        for status in ('missing_source','empty_window','recovering'):
            r=Renewal()
            check(r,4,3)
            self.assertEqual(check(r,5,top=6,p=-1,status=status),6)
            self.assertEqual(check(r,6,final=True),6)
            self.assertFalse(r.entries)

    def test_branch_controls(self):
        for mode in MODES:
            r=Renewal(mode)
            self.assertEqual(check(r,4,3,1),3)
            self.assertEqual(check(r,5),3 if mode in ('prior_only','renew','majority') else 6)
            self.assertEqual(check(r,6,inter=3),3 if mode in ('interval_only','renew','majority') else 6)
            self.assertEqual(check(r,7),3 if mode=='majority' else 6)

    def test_peak(self):
        self.assertEqual(peak(()),(6,-1))
        self.assertEqual(peak((0,0,.7,0,0,.3)),(2,700000))
        with self.assertRaises(ValueError):
            peak((0,0,0,0,0,float('nan')))

    def test_receiver_gaps_and_retirement(self):
        rx=RenewalReceiver()
        t=STEP*4
        self.assertEqual(rx.receive(packet(4,3),t+1).possible,(3,))
        self.assertEqual(rx.current(*IDS,t+DUE).possible,ALL)
        self.assertEqual(rx.receive(packet(6,5),t+DUE+1).reason,'delivery_gap')
        self.assertEqual(rx.receive(packet(7,6),t+DUE+2).possible,ALL)
        self.assertEqual(rx.receive(packet(8,3,True),t+DUE+3).possible,ALL)
        with self.assertRaises(ValueError):
            rx.receive(packet(9,0),t+DUE+4)

    def test_no_spoof(self):
        for row in (packet(4,0,status='missing_source'), packet(4,True),
                    dict(packet(4,0),responses=reply(5,0,'observed'))):
            with self.assertRaises(ValueError):
                RenewalReceiver().receive(row,STEP*4)

    def test_shared_stream_matches_deployable(self):
        direct=RenewalMonitor()
        shared=Combined()
        targets={k:m.receiver(k) for k in m.RULES}
        for tick in range(4,33):
            src=dict(m.SOURCES)
            if tick==11:
                src['flow']=False
            at=tick*STEP-5_000_000
            flow=dict(source='flow',bytes=1000,occurred_ns=at,received_ns=at)
            evs=[flow] if tick not in (4,11) else []
            row=dict(session=IDS[0],task=IDS[1],tick=tick,final=tick==32,sources=src,events=evs)
            msg=direct.update(row)
            other=shared.update(dict(row,events=[dict(source='flow',bytes=1000,
                                    occurred_s=at/1e9,received_s=at/1e9) for e in evs]))
            self.assertEqual(msg['responses'],other['responses']['renew'])
            for k,rx in targets.items():
                rx.receive(dict(msg,mode=k,responses=other['responses'][k]),tick*STEP+2)
        self.assertFalse(direct.rule.entries)


if __name__ == '__main__':
    unittest.main()
