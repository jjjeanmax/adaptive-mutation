import io
import json
import unittest

from workflow_queue_redundancy_live import continuous
from workflow_queue_redundancy_live.operator_view import filter_lines


class DualOperatorViewTests(unittest.TestCase):
    def test_same_tick_retains_both_modes_and_independent_source_quality(self):
        sid = 'a'*32
        b = ['fixture', 5, sid, 'fixture-boot', 'CLOCK_MONOTONIC', 2, 1, 0]
        ready = dict(type='ready',version=continuous.VERSION,binding=b,source_sid=2,
                     epoch='a'*32,model_sha256=continuous.stream.MODEL_SHA,policy_sha256=continuous.stream.POLICY_SHA)
        gap = dict(type='decision',stream_version='W-Q2-stream/1',binding=b,tick_id=f'g005/{sid}/15000000',
                   tick_ns=15_000_000,point={'A':0,'B':0},age_ns=100,reason='queue_sample_failed',
                   decision_basis='train_prevalence',assumed_prevalence={'A':.1,'B':.1},measured_probability={'A':None,'B':None})
        fresh = dict(gap,mode='dual',point={'A':1,'B':0},reason=None,decision_basis='fresh_queue',
                     measured_probability={'A':.9,'B':.1},assumed_prevalence=None)
        receipt = dict(type='receipt_status',status='wrong_sid',channel='reserve',binding=b)
        inputs = [ready,dict(gap,mode='primary'),fresh,gap,dict(gap,mode='reserve'),receipt,dict(type='stopped',binding=b)]
        raw = b''.join(json.dumps(x).encode()+b'\n' for x in inputs)
        output = io.BytesIO()
        self.assertEqual(filter_lines(io.BytesIO(raw),output),2)
        ready_out,first,second,absent,invalid,status,stopped = map(json.loads,output.getvalue().splitlines())
        self.assertEqual(first['tick_id'],second['tick_id'])
        self.assertEqual((first['mode'],second['mode']),('primary','dual'))
        self.assertEqual((first['point'],second['point']),({'A':0,'B':0},{'A':1,'B':0}))
        self.assertEqual((first['telemetry_unavailable'],second['telemetry_unavailable']),(True,False))
        self.assertEqual([x['type'] for x in (absent,invalid)],['format_error']*2)
        self.assertEqual([x['event_type'] for x in (ready_out,status,stopped)],['ready','receipt_status','stopped'])
        self.assertEqual((status['channel'],status['status']),('reserve','wrong_sid'))
