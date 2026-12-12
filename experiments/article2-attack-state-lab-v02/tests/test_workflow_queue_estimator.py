import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB))

from workflow_queue_v1.dataset import known
from workflow_queue_v1 import runtime


class QueueEstimationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.bind=('r',8,'a'*32,'b','CLOCK_MONOTONIC',12,33,1_000_000_000)
        self.t0=self.bind[-1]
        m={'profile':'W-Q1','registration_sha256':'test-only','max_age_ns':18_000_000,
           'feature_names':list(runtime.FIELDS),'mean':[0.]*8,'scale':[1.]*8,
           'heads':{c:{'coefficients':[1.,0.]*4,'temperature':1.,'intercept':-3.} for c in 'AB'},
           'train_prevalence':{'A':.1,'B':.2}}
        def artifact(name,obj):
            path=root/name
            data=json.dumps(obj).encode()
            path.write_bytes(data)
            return path,hashlib.sha256(data).hexdigest()
        self.mfile,self.mpin=artifact('model',m)
        p={'profile':'W-Q1','registration_sha256':'test-only','model_sha256':self.mpin,
           'runtime_sha256':hashlib.sha256(Path(runtime.__file__).read_bytes()).hexdigest(),
           'thresholds':{'A':.75,'B':.5}}
        self.pfile,self.ppin=artifact('policy',p)
        self.engine=runtime.load_model(self.mfile,self.mpin,self.pfile,self.ppin)
        self.s=self.engine.enroll(self.bind,runtime.SCHEDULE)

    def sample(self,ms,good=True):
        t=self.t0+ms*1_000_000
        out={k:(2 if good else None) for k in runtime.FIELDS}
        return {**out,'received_ns':t,'lower_ns':t-100,'ok':good}

    def test_strict_prefix_stale_and_session_isolation(self):
        self.s.receive(self.bind,self.sample(15))
        first=self.s.decide(self.t0+15_000_000)
        self.assertEqual(first['point'],{'A':0,'B':0})
        self.assertEqual(first['decision_basis'],'train_prevalence')
        self.assertEqual(first['measured_probability'],dict(A=None,B=None))
        self.assertEqual(self.s.decide(self.t0+30_000_000)['point'],{'A':1,'B':1})
        self.assertEqual(self.s.decide(self.t0+45_000_000)['reason'],'stale_sample')
        with self.assertRaises(ValueError):
            self.s.receive((*self.bind[:-1],self.t0+1),self.sample(50))
        with self.assertRaises(ValueError):
            self.engine.enroll(self.bind,runtime.SCHEDULE)

    def test_reject_invalid_measurement_or_runtime_artifacts(self):
        bad=self.sample(12)
        bad['a_depth']=3
        with self.assertRaises(ValueError):
            self.s.receive(self.bind,bad)
        self.s.receive(self.bind,self.sample(13,False))
        self.assertEqual(self.s.decide(self.t0+15_000_000)['reason'],'queue_sample_failed')
        with self.assertRaises(ValueError):
            runtime.load_model(self.mfile,'0'*64,self.pfile,self.ppin)

    def test_censored_boundary_allows_additional_conclusive_interval(self):
        intervals=[[3,5,None,None],[20,21,30,31]]
        self.assertEqual([known(intervals,u) for u in (0,4,9,20,21,29,30,78)],
                         [0,None,None,None,1,1,None,None])


if __name__=='__main__':
    unittest.main()
