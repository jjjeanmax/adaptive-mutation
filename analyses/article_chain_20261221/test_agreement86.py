from pathlib import Path
import subprocess
import sys
import unittest

from agreement86 import FILE,selection,sha
from phase_agreement import Agreement
from state_estimator import StateDecision

A,B = ('s','1'),('s','2')
UNKNOWN = tuple(range(6))
RAW = StateDecision((.7,.3,0,0,0,0),UNKNOWN,'uncertain')


class AgreementTests(unittest.TestCase):
    def test_isolated_worker(self):
        pin = sha(FILE)
        selection(pin)
        data = subprocess.run([sys.executable,'-I','-B',str(Path(__file__).with_name('agreement86.py')),
                               '--worker'],input=b'',capture_output=True,check=True,timeout=60)
        self.assertEqual(data.stdout.strip(),b'"ready"')

    def test_disjoint_keys_reset_and_age(self):
        a = Agreement(support=.7,age_ms=100)
        self.assertIs(a.update(A,RAW,1),RAW)
        self.assertIs(a.update(B,RAW,1),RAW)
        self.assertEqual(a.update(A,RAW,100_000_000).possible,(0,))
        self.assertEqual(a.update(A,RAW,100_000_001).possible,UNKNOWN)
        missing = StateDecision((),UNKNOWN,'missing_source')
        self.assertIs(a.update(A,missing,None),missing)
        self.assertIs(a.update(A,RAW,1),RAW)
        a.close(A)
        self.assertIs(a.update(A,RAW,1),RAW)

    def test_no_promotion_at_chosen_cutoff(self):
        a = Agreement(**selection(sha(FILE)))
        self.assertIs(a.update(A,RAW,1),RAW)
        self.assertIs(a.update(A,RAW,1),RAW)
