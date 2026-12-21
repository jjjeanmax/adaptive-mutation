"""One- and two-operation checks at the observation and receipt boundaries."""
from copy import deepcopy
from io import BytesIO
from unittest import TestCase
from uuid import uuid4

from . import eve_service as trial, eve_service_zones as zones, run
from ..task_stream import WORK_VERSION
from ..task_support import support_blocks


def frames(job, lane, version):
    op = uuid4().hex
    core = dict(session=job['session'], task=job['tasks'][lane], operation=op, version=version)
    txn = dict(id=uuid4().hex, src='inside', dst='store', channel=None)
    return (dict(core, incident=True, request=dict(txn, fields=['access'])),
            dict(core, result=dict(txn, access=False, items=None)), dict(core, entries=zones.directory()))


class Endpoint(TestCase):
    def test_isolation(self):
        job = dict(session='s',tasks=['t','u'])
        observers = trial.setup(job,'clock')[0]
        for version in (1, 2):
            current, other = (frames(job, i, version) for i in (0, 1))
            for arm, obs in observers.items():
                t = 10*version
                trial.update(obs,arm,current,other,t,t+1)
                row = dict(obs.decide(t+2),type='decision',observer_profile=WORK_VERSION)
                expected = {'paired':['q2'], 'inverted':['q0'], 'unattributed':['q0','q2']}
                self.assertEqual(row['phases'], expected.get(arm, ['q1','q2','q3','q4','q5']))
                if len(row['phases']) == 1:
                    self.assertEqual(support_blocks(row), [])
                if arm == 'paired':
                    for key in ('service_evidence','execution_evidence_id','operation_binding',
                                'valid_until_ns','service_cut_ns','work_evidence_ids','service_status'):
                        broken = deepcopy(row)
                        del broken[key]
                        self.assertTrue(support_blocks(broken), key)
                    row['service_evidence'][trial.RESULT] = row['service_evidence'][trial.REQUEST]
                    self.assertTrue(support_blocks(row))

    def test_zones(self):
        req = dict(version=1, **{k:uuid4().hex for k in ('session','task','operation','nonce')})
        out, journal = BytesIO(), BytesIO()
        zones.run(BytesIO(run.encode(req)), journal, out)
        self.assertEqual(out.getvalue(), journal.getvalue())
        self.assertEqual(len(run.parse(out.getvalue())['entries']), 3)
        with self.assertRaises(ValueError):
            zones.run(BytesIO(run.encode(req)*2), journal, out)
