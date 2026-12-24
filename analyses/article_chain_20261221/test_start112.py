"""Wire compatibility, delayed delivery and predeclared comparison rules."""
import unittest
from random import Random
from start_live112 import Combined, MODES, RULES, receiver, parse, pack
from start_verify112 import restore
from start_measure112 import perturb
from phase_read_start import EntryMonitor
from phase_monitor import STEP, ALL
from test_pulse112 import convert, triple, event, MS, stream_row, TICKS


class Start(unittest.TestCase):
    def test_new_delivery(self):
        events = [event('flow',i*MS) for i in range(5000)]
        a = restore(events,'start',Random(1123026),Random(1123027))
        b = perturb(events,'markov',Random(1123026),Random(1123027))
        self.assertEqual(a,b)
        self.assertTrue(0<len(a)<len(events))

    def test_shared_and_standalone_monitors(self):
        shared=Combined()
        separate={m:EntryMonitor(m) for m in MODES}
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
            self.assertFalse(obj.history112.entries or obj.decision.last or shared.decisions[m].base.entries)
