import subprocess
import sys
import tempfile
import threading
import time
import json
import queue
import unittest
from pathlib import Path

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB))
from workflow_queue_v2.stream import Service,PERIOD_NS,MAX_INPUT_MESSAGES


FILES=LAB/'workflow_queue_v2'/'measured'
MS=1_000_000


class PerpetualQueueTests(unittest.TestCase):
    def setUp(self):
        self.b=('r',8,'a'*32,'b','CLOCK_MONOTONIC',13,17,100*MS)
        self.service=Service(FILES/'wq2-model.json',FILES/'wq2-policy.json')
        self.s=self.service.enroll(self.b)
        self.out=[]

    def row(self,ix,ms,depth=1):
        return {'slot':ix,'ok':True,'received_ns':ms*MS,'lower_ns':ms*MS-1,
                'a':depth,'b':0,'a_depth':depth,'b_depth':0}

    def put(self,ix,t,depth=1,b=None,receipt=None):
        return self.s.receive(self.b if b is None else b,self.row(ix,t,depth),
                              (t if receipt is None else receipt)*MS,self.out.append)

    def test_long_unbounded_catchup_and_input_arriving_after_old_ticks(self):
        self.put(0,104,3,receipt=161)
        self.assertEqual(len(self.out),4)
        self.assertTrue(all(r['reason']=='no_received_sample' for r in self.out))
        self.s.advance(176*MS,self.out.append)
        self.assertEqual(self.out[-1]['reason'],'stale_sample')
        self.s.advance(1200*MS,self.out.append)
        self.assertEqual([r['tick_ns'] for r in self.out],list(range(115*MS,1200*MS+1,PERIOD_NS)))
        self.assertTrue(all(r['measured_probability']['A'] is None for r in self.out))

    def test_corruption_and_wrong_identity_with_recovery_and_bounded_memory(self):
        self.put(0,104,3)
        self.assertEqual(self.put(1,111,1,b=(*self.b[:-1],self.b[-1]+1)),'rejected_foreign_binding')
        self.s.advance(115*MS,self.out.append)
        self.assertEqual(self.out[-1]['history_peak']['A'],3)
        self.assertEqual(self.s.receive(self.b,{},116*MS,self.out.append),'reset_malformed_receipt')
        self.s.advance(130*MS,self.out.append)
        self.assertEqual(self.out[-1]['reason'],'malformed_receipt')
        self.put(2,133,1)
        self.s.advance(145*MS,self.out.append)
        self.assertEqual(self.out[-1]['history_peak']['A'],1)
        self.assertFalse(self.s.history.pending)
        self.s.advance(160*MS,self.out.append)
        self.assertEqual(self.out[-1]['reason'],'stale_sample')
        self.put(3,164,1)
        self.s.advance(175*MS,self.out.append)
        self.assertEqual(self.out[-1]['decision_basis'],'fresh_queue')
        for i in range(400):
            self.s.receive(self.b,self.row(4+i,201+i,1),(201+i)*MS,lambda r:None)
        self.assertEqual(len(self.s.history.pending),0)

    def test_explicit_reenrollment_uses_new_epoch_and_isolated_session(self):
        others=(*self.b[:2],'c'*32,*self.b[3:5],23,43,self.b[-1])
        s2=self.service.enroll(others)
        self.put(1,104,3)
        s2.advance(115*MS,self.out.append)
        self.assertEqual(self.out[-1]['reason'],'no_received_sample')
        with self.assertRaises(ValueError):
            self.service.enroll(self.b)
        self.service.close(self.s,116*MS,self.out.append)
        self.assertFalse(self.s.active)
        current=(*self.b[:-1],130*MS)
        again=self.service.enroll(current)
        self.assertEqual(again.receive(self.b,self.row(3,135),136*MS,self.out.append),'rejected_foreign_binding')
        again.advance(145*MS,self.out.append)
        self.assertEqual(self.out[-1]['reason'],'no_received_sample')
        self.service.close(again,160*MS,self.out.append)
        self.service.close(s2,160*MS,self.out.append)
        self.assertEqual((self.service.workers,self.service.sessions),({},{}))

    def test_real_clock_cli_over_315ms_and_explicit_stop(self):
        cmd=[sys.executable,'-B','-m','workflow_queue_v2.stream','--run-id','timing-test',
             '--group','8','--sid','e'*32,'--boot','local-test-clock','--pid','123','--pid-start','4']
        with subprocess.Popen(cmd,cwd=LAB,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              text=True,encoding='utf-8') as process:
            records=queue.Queue()
            def consume():
                for line in process.stdout:
                    records.put(json.loads(line))
            reader=threading.Thread(target=consume,daemon=True)
            reader.start()
            try:
                ready=records.get(timeout=5)
                self.assertEqual(ready['type'],'ready')
                b=ready['binding']
                process.stdin.write('not json\n'+json.dumps({'type':'sample','binding':b,'sample':{}})+'\n')
                process.stdin.flush()
                ticks=[]
                while len(ticks)<32:
                    msg=records.get(timeout=5)
                    if msg['type']=='decision':
                        ticks.append(msg)
                self.assertEqual([m['tick_ns'] for m in ticks],[b[-1]+PERIOD_NS*i for i in range(1,33)])
                self.assertTrue(all(m['issued_ns']>=m['tick_ns'] and m['point']=={'A':0,'B':0} for m in ticks))
                process.stdin.write(json.dumps({'type':'stop','binding':b})+'\n')
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=5),0)
            finally:
                if process.poll() is None:
                    process.kill()
                reader.join(timeout=1)

    def test_closed_stdin_keeps_timer_running(self):
        cmd=[sys.executable,'-B','-m','workflow_queue_v2.stream','--run-id','eof',
             '--group','8','--sid','e'*32,'--boot','eof-test','--pid','123','--pid-start','4']
        with tempfile.TemporaryFile() as output:
            p=subprocess.Popen(cmd,cwd=LAB,stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and output.tell()<15_000:
                    time.sleep(.025)
                self.assertIsNone(p.poll())
            finally:
                p.terminate()
                p.wait(timeout=5)
            output.seek(0)
            rows=[json.loads(line) for line in output if line.endswith(b'\n')]
            ticks=[r for r in rows if r['type']=='decision']
            self.assertGreater(len(ticks),21)
            self.assertTrue(all(r['reason']=='no_received_sample' for r in ticks))


if __name__=='__main__':
    unittest.main()
