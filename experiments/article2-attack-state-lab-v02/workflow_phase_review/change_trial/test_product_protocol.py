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

from . import eve_product as protocol
from .eve_blind import perform, run, echoed


class TestProtocol(unittest.TestCase):
    def test_roundtrip(self):
        with ExitStack() as stack:
            peers = {}
            for name, script in (('reader','eve_serial_peer.py'),('consumer','eve_product_peer.py'),
                                 ('registry','eve_product_registry.py')):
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
                self.assertTrue(echoed(req,answer,peer,protocol))
                return dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=time.perf_counter_ns())

            self.assertEqual(ask('registry',dict(width=4)),dict(width=4))
            jobs = [run.parse(peers['consumer'].stdout.readline()) for _ in range(81)]
            self.assertEqual(set(run.parse(peers['consumer'].stdout.readline())),{'truth_sha256'})
            predictions = []
            perform(jobs,call,time.perf_counter_ns,predictions.append,protocol=protocol)
            self.assertEqual(Counter(tuple(p['estimate']['scoped']) for p in predictions),
                             {('q0','q3'):216, ('q5',):108})
            for proc in peers.values():
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=10),0)


if __name__ == '__main__':
    unittest.main()
