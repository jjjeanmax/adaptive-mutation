import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from workflow_queue_v2.operator_view import filter_lines,operator_view


class OperatorTests(unittest.TestCase):
    def setUp(self):
        sid='c'*32
        self.row={'type':'decision','stream_version':'W-Q2-stream/1','point':{'A':0,'B':1},
                  'reason':None,'decision_basis':'fresh_queue','age_ns':1000,
                  'assumed_prevalence':None,'measured_probability':{'A':0.,'B':.7},
                  'tick_ns':15_000_001,'tick_id':f'g001/{sid}/15000001',
                  'binding':['r',1,sid,'b','CLOCK_MONOTONIC',10,1,1]}

    def test_quality_is_orthogonal_to_each_binary_value(self):
        fresh=operator_view(self.row)
        self.assertFalse(fresh['telemetry_unavailable'])
        self.assertEqual(fresh['point'],{'A':0,'B':1})
        degraded=dict(self.row,reason='queue_sample_failed',decision_basis='train_prevalence',
                      assumed_prevalence={'A':.1,'B':.3},measured_probability={'A':None,'B':None})
        view=operator_view(degraded)
        self.assertEqual(view['point'],fresh['point'])
        self.assertTrue(view['telemetry_unavailable'])
        self.assertEqual(view['reason'],'queue_sample_failed')
        self.assertEqual(view['activity_label'],'Активность по измерениям неизвестна')
        self.assertEqual(view['activity_evidence'],'unknown')

    def test_incomplete_or_contradictory_parts_report_format_errors(self):
        for row in (dict(self.row,point={'A':False,'B':0}),dict(self.row,reason='stale_sample'),
                    dict(self.row,decision_basis='train_prevalence'),dict(self.row,tick_id='whatever'),
                    dict(self.row,age_ns=30_000_000)):
            with self.assertRaises(ValueError):
                operator_view(row)
        inp=b'not JSON\n{"x":0,"x":1}\n'+json.dumps(self.row).encode()+b'\n'
        out=io.BytesIO()
        self.assertEqual(filter_lines(io.BytesIO(inp),out),2)
        rows=[json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual([r['type'] for r in rows],['format_error','format_error','operator_state'])
        self.assertEqual([r['line'] for r in rows[:2]],[1,2])

    def test_bad_lifecycle_and_non_json_numbers_do_not_mask_next_tick(self):
        events=[b'{"type":"ready","binding":[1,2,3,4,5,6,7,8]}',
                b'{"type":"ready","binding":null,"x":NaN}',
                json.dumps(self.row).encode()]
        out=io.BytesIO()
        self.assertEqual(filter_lines(io.BytesIO(b'\n'.join(events)+b'\n'),out),2)
        rows=[json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([r['type'] for r in rows],['format_error','format_error','operator_state'])

    def test_non_decisions_stay_non_decisions(self):
        rd={'type':'ready','binding':self.row['binding']}
        inp=io.BytesIO((json.dumps(rd)+'\n').encode())
        out=io.BytesIO()
        self.assertEqual(filter_lines(inp,out),0)
        event=json.loads(out.getvalue())
        self.assertEqual(event['type'],'upstream_event')
        self.assertNotIn('point',event)


if __name__=='__main__':
    unittest.main()
