"""Cross-check the local monitor with the sealed two-channel measurement worker."""
from pathlib import Path
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))

import measure102 as bench
from live102 import Stream, Consumer, MODES, parse
from test_live98 import row
from phase_monitor import Monitor, Receiver, STEP, ALL


def convert(r):
    def event(e):
        v = e.copy()
        for stamp in ('occurred','received'):
            v[stamp+'_ns'] = round(v.pop(stamp+'_s')*10**9)
        return v
    return dict(r,events=[event(e) for e in r['events']])


class Bridge(unittest.TestCase):
    def test_interleaved(self):
        combined = Stream()
        standalone = {m:Monitor(m) for m in MODES}
        receiver = {m:Receiver(m) for m in MODES}
        for tick in range(4,36):
            for task in ('a','b'):
                r = row(tick,task,final=tick==35,traffic=task=='a' or tick%3==0,
                        missing='auth' if tick==10 and task=='a' else None)
                expected = combined.update(r)
                for m in MODES:
                    msg = standalone[m].update(convert(r))
                    self.assertEqual([list(x) for x in expected['responses'][m]],msg['responses'])
                    self.assertEqual(expected['source'],msg['source'])
                    view = receiver[m].receive(msg,tick*STEP+1)
                    if tick==35 or tick==10 and task=='a':
                        self.assertEqual(view.possible,ALL)

    def test_real_transport(self):
        cmd = [sys.executable,'-I','-B',str(bench.HERE/'live102.py')]
        validator = Consumer()
        with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
            try:
                self.assertEqual(parse(p.stdout.readline()),'ready')
                for t in (4,5,6):
                    _,views,times = bench.exchange(p,validator,row(t,traffic=True,final=t==6),0)
                    self.assertEqual(set(views),set(MODES))
                    self.assertLessEqual(times[1],times[2])
            finally:
                p.stdin.close()
            self.assertEqual(p.wait(timeout=30),0)
