"""Live protocol smoke test over three local child processes in empty workspaces."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

from . import eve_output_policy as protocol
from .eve_output_policy import perform, run, echo


class TestProtocol(unittest.TestCase):
    def test_roundtrip(self):
        with ExitStack() as stack:
            peers = {}
            for name, script in (('reader','eve_serial_peer.py'),('source','eve_use_source.py'),
                                 *((a,'eve_use_sink.py') for a in protocol.ARMS)):
                folder = stack.enter_context(tempfile.TemporaryDirectory())
                peers[name] = stack.enter_context(subprocess.Popen(
                    [sys.executable,'-I','-B','-u',str(Path(__file__).with_name(script))],
                    cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE))

            def ask(peer, request):
                proc = peers[peer]
                proc.stdin.write(run.encode(request))
                proc.stdin.flush()
                return run.parse(proc.stdout.readline())

            def call(peer, req):
                req = dict(req, nonce=uuid4().hex)
                sent = time.perf_counter_ns()
                answer = ask(peer,req)
                self.assertTrue(echo(peer,req,answer))
                return dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=time.perf_counter_ns())

            def register(identity,w,mirror):
                return dict(identity,width=w,mirror=mirror,slot=uuid4().hex,primary=uuid4().hex,
                            second=uuid4().hex,registered_ns=time.perf_counter_ns())
            jobs = [run.parse(peers['source'].stdout.readline()) for _ in range(81)]
            self.assertEqual(set(run.parse(peers['source'].stdout.readline())),{'truth_sha256'})
            predictions = []
            perform(jobs,(4,False,'early'),call,register,time.perf_counter_ns,predictions.append)
            self.assertEqual(Counter(tuple(p['estimate']['immediate']) for p in predictions),
                             {('q0',):108, ('q3',):108, ('q5',):108})
            for proc in peers.values():
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=10),0)


if __name__ == '__main__':
    unittest.main()
