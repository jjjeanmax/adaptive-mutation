"""Wire compatibility, delayed delivery and predeclared comparison rules."""
import unittest
from random import Random
from live113 import Combined, MODES, RULES, receiver, parse, pack
from verify113 import restore
from measure113 import perturb
from phase_recent_read import RecentMonitor, RecentRead
from choose113 import allowed
from phase_monitor import STEP, ALL
from test_pulse112 import convert, triple, event, MS, stream_row, TICKS


class Recent(unittest.TestCase):
    def test_new_delivery(self):
        events = [event('flow',i*MS) for i in range(5000)]
        for k,(mode,kind) in enumerate((('single','sporadic'),('bursts','markov'))):
            a = restore(events,mode,Random(1132026+k),Random(1133026+k))
            b = perturb(events,kind,Random(1132026+k),Random(1133026+k))
            self.assertEqual(a,b)
            self.assertTrue(0<len(a)<len(events))

    def test_shared_and_standalone_monitors(self):
        shared=Combined()
        separate={m:RecentMonitor(m) for m in MODES}
        targets={m:receiver(m) for m in RULES}
        seen={(m,job):set() for m in RULES for job in 'ab'}
        for tick in TICKS:
            for job in 'ab':
                r=stream_row(tick,job)
                if job=='a' and tick in (4,9,13,16):
                    r['events'].extend(triple(tick*STEP-5*MS))
                if job=='b' and tick==12:
                    r['events'].extend(triple(tick*STEP-5*MS))
                if tick==5 and job=='a':
                    r['events'].append(event('POST',180*MS,215*MS))
                msg=parse(pack(shared.update(parse(pack(r)))))
                self.assertEqual(set(msg['responses']),set(RULES))
                for m,obj in separate.items():
                    packet=obj.update(convert(r))
                    self.assertEqual(packet['responses'],msg['responses'][m])
                    self.assertEqual(packet['source'],msg['source'])
                    self.assertEqual(obj.history112.entries,shared.recent.entries)
                for m,target in targets.items():
                    for request,_,_ in msg['responses'][m]:
                        self.assertNotIn(request,seen[m,job])
                        seen[m,job].add(request)
                    view=target.receive(dict(packet,mode=m,responses=msg['responses'][m]),tick*STEP+2)
                    if r['final'] or not all(r['sources'].values()):
                        self.assertEqual(view.possible,ALL)
        self.assertTrue(all(v==set(TICKS) for v in seen.values()))
        self.assertFalse(shared.recent.entries)
        for m,obj in separate.items():
            self.assertFalse(obj.history112.entries or obj.decision.past or shared.decisions[m].base.entries)


def early(mode,seq):
    obj = RecentRead(mode)
    for t,(a,b,p) in enumerate(seq,4):
        reply = obj.apply(('s','t'),t,a,b,p,[] if t==len(seq)+3 else [(t,6,'uncertain')],
                          MS,final=False,available=True)
    return bool(reply)


class Watch(unittest.TestCase):
    def test_false_alarm_after_three_empty(self):
        for m in MODES:
            self.assertFalse(early(m,[(6,6,-1)]*3+[(6,6,509564)]))

    def test_only_one_cut(self):
        for m in MODES:
            self.assertEqual(early(m,[(6,5,500000)]),m=='explicit')
            self.assertTrue(early(m,[(6,6,1),(6,5,500000)]))
            self.assertFalse(early(m,[(6,6,1),(6,5,499999)]))

    def test_bridge_order_and_boundary(self):
        ready=(4,4,0)
        empty=(6,6,0)
        test=(6,6,600000)
        self.assertTrue(early('bridge',[ready]+[empty]*9+[test]))
        self.assertFalse(early('bridge',[ready]+[empty]*10+[test]))
        for barrier in [(0,6,2),(6,2,1),(6,6,-1),(5,5,500001)]:
            self.assertFalse(early('bridge',[ready,barrier,empty,test]))

    def test_continuity_compared_to_prefix(self):
        rng=Random(113)
        for i in range(120):
            seq=[rng.choice([(6,6,-1),(6,6,0),(4,4,0),(3,6,10000),(6,0,5000)])
                 for _ in range(rng.randint(0,21))]
            seq.append((6,rng.choice([5,6]),500000))
            log=[[0]*3+[x,y]+[0]*17+[p] for x,y,p in seq]
            for m in MODES:
                self.assertEqual(early(m,seq),allowed(log,len(log)-1,m))

    def test_gap_resets_and_jobs_do_not_mix(self):
        obj=RecentRead('bridge')
        obj.apply('a',4,4,4,0,[(4,4,'observed')],None,available=True,final=False)
        self.assertFalse(obj.apply('b',4,6,6,550000,[],0,available=True,final=False))
        obj.apply('a',5,6,6,-1,[(5,6,'missing_source')],None,available=False,final=False)
        self.assertFalse(obj.apply('a',6,6,6,550000,[],0,available=True,final=False))

    def test_late_answer_omitted_once(self):
        for m in MODES:
            obj=RecentRead(m)
            obj.apply('a',4,4,4,0,[(4,4,'observed')],None,available=True,final=False)
            self.assertEqual(obj.apply('a',5,6,5,550000,[],0,available=True,final=False),
                             [(5,5,'observed')])
            self.assertEqual(obj.apply('a',6,6,6,-1,[(5,6,'missing_source'),(6,6,'missing_source')],
                                       None,available=False,final=True),[(6,6,'missing_source')])
            self.assertFalse(obj.base.entries or obj.past)
