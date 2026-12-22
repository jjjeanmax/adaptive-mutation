"""Only released open answers may enter the offline controller check."""
from copy import deepcopy
from hashlib import sha256
import subprocess
import sys
import unittest

from handoff import BASE, PHASES, decision, export, observations, wire


class DeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logs,acks = next(observations('observed'))
        cls.args = logs[0],logs[0]['info']['rows'][0],acks[0][0]

    def test_driver(self):
        digests = dict(observed='34a09d34a019a52eed78430621ff7f55b70700c23375c54dc7c3d736ab4be03a',
                       observed_mtd='a90f5e227891c5909e99e4b9eeea951d58c104caca6c479173ca4435a300c317')
        rows = []
        for node,expected in digests.items():
            batch = export(node)
            self.assertEqual(sha256(b''.join(map(wire,batch))).hexdigest(),expected)
            self.assertEqual(sum(not r['timely'] for r in batch),8 if node=='observed_mtd' else 0)
            rows.extend(batch)
        for row in rows:
            self.assertEqual(set(row),{'node','session','epoch','task','operation','version',
                                        'profile','phases','issued_ns','received_ns','at_use_ns',
                                        'deadline_ns','timely'})
            self.assertIn('q0',row['phases'])
            self.assertLessEqual(row['issued_ns'],row['received_ns'])
            self.assertLessEqual(row['received_ns'],row['at_use_ns'])
        # The candidate policies check the q0 veto before accessing the
        # snapshot. This verifies that branch only, with no claimed history.
        probe = """
from choice import pick
from json import load
import sys
rows = load(sys.stdin)
for policy in ('PI_phase','Pstate'):
    count = sum(pick(policy,phases,'none',0)=='a0' for phases in rows)
    print(policy,count)
"""
        result = subprocess.run([sys.executable,'-X','utf8','-B','-S','-c',probe],cwd=BASE.parent,
                                input=wire([row['phases'] for row in rows]),
                                check=True,stdout=subprocess.PIPE)
        self.assertEqual(result.stdout.splitlines(),[b'PI_phase 11520',b'Pstate 11520'])

    def test_future_outcome_unused(self):
        args = deepcopy(self.args)
        del args[2]['written']
        self.assertEqual(decision('observed',*args),decision('observed',*self.args))

    def test_mismatch_and_invalid_clock(self):
        for edit in (dict(tx='other'),dict(applied=0),dict(checked=True)):
            args = deepcopy(self.args)
            args[2].update(edit)
            with self.assertRaises(ValueError):
                decision('observed',*args)

    def test_no_widening_or_narrowing_by_consumer(self):
        for phases in (['q0'],list(PHASES)):
            args = deepcopy(self.args)
            args[2]['answers']['open']=phases
            with self.assertRaisesRegex(ValueError,'receipt mismatch'):
                decision('observed',*args)

    def test_exact_deadline(self):
        log,r,ack = deepcopy(self.args)
        ack.update(applied=log['info']['begin']+250_000_000)
        ack['answers']['open']=list(PHASES)
        self.assertFalse(decision('observed',log,r,ack)['timely'])
