"""Identity, chronology and equal-action checks for the passive primary-log audit."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import endpoint96 as e


def base(**changes):
    return dict(dict(session='s',task='t',operation='o',version=1),**changes)


def stream(session='s',prefix=''):
    return {(session,t,prefix+t+str(v),v,1):
            (('object',),dict(timely=True,lead_ns=1,latency_ns=4),['q0','q5'])
            for t in ('a','b') for v in (1,2)}


class Identity(unittest.TestCase):
    def test_strict_json(self):
        with self.assertRaises(ValueError):
            json.loads('{"key":1,"key":2}',object_pairs_hook=e.strict)

    def test_wrong_version_task_and_receipt(self):
        entry = base(nonce='one')
        call = dict(request=entry,reply=entry,sent_ns=2,arrived_ns=3)
        self.assertEqual(e.joined(call,entry),(2,3))
        for bad in (base(version=2),base(task='b'),base(session='a'),base(operation='c'),base(nonce='two')):
            with self.assertRaises(ValueError):
                e.joined(dict(call,request=bad),entry)
        with self.assertRaises(ValueError):
            e.joined(call,base(nonce='two'))
        with self.assertRaises(ValueError):
            e.joined(dict(call,arrived_ns=1),entry)

    def test_timing_boundaries(self):
        point = dict(start_ns=1,tick_ns=3,issued_ns=4,received_ns=e.DUE+1)
        self.assertTrue(e.timing(point,2,3,e.DUE+2,e.DUE+3)['timely'])
        self.assertFalse(e.timing(point,2,3,e.DUE+1,e.DUE+3)['timely'])
        self.assertFalse(e.timing(dict(point,received_ns=e.DUE+2),2,3,e.DUE+4,e.DUE+4)['timely'])
        for arrival,cut in ((3,3),(4,3),(2,4),(True,3)):
            with self.assertRaises(ValueError):
                e.timing(point,arrival,cut,e.DUE+3,e.DUE+3)
        with self.assertRaises(ValueError):
            e.timing(dict(point,issued_ns=1),2,3,e.DUE+3,e.DUE+3)

    def test_stale_zone_or_task(self):
        msg = dict(id='one',src='a',dst='b',channel='x')
        target = base(request=msg,result=dict(msg,items=None,access=None))
        zones = base(entries=[dict(endpoint=n,zone=n,external=False) for n in ('a','b')])
        self.assertEqual(e.service_record(target,zones),('logical_channel','a','b'))
        with self.assertRaises(ValueError):
            e.service_record(target,dict(zones,version=2))
        with self.assertRaises(ValueError):
            e.service_record(target,dict(zones,task='other'))
        with self.assertRaises(ValueError):
            e.service_record(target,dict(zones,entries=[dict(k,zone='a') for k in zones['entries']]))
        with self.assertRaises(ValueError):
            e.service_record(dict(target,result=dict(target['result'],channel='other')),zones)

    def test_different_page_and_false_storage(self):
        page = bytes(range(64))
        read = base(parts=1,data=page.hex(),sha256=sha256(page).hexdigest())
        request = dict(data=page.hex())
        consumer = base(part=1,query_digest=None,object_id='o',matches=None,
                        stored_digest=sha256(page[12:16]).hexdigest())
        good = e.consumed(read,request,consumer)
        self.assertEqual(good,e.consumed(read,request,dict(consumer,object_id='other')))
        for changed in (dict(part=2),dict(version=2),dict(task='other'),dict(stored_digest='different')):
            with self.assertRaises(ValueError):
                e.consumed(read,request,dict(consumer,**changed))

    def test_never_join_on_session_alone(self):
        self.assertFalse(any(e.overlap(stream(),stream('new')).values()))
        self.assertEqual(e.overlap(stream(),stream(prefix='different')),
                         dict(session=1,session_task=2,session_task_version=4,session_task_version_operation=0))
        data = stream()
        data['s','a','different',1,2] = next(iter(data.values()))
        with self.assertRaises(ValueError):
            e.roster(data)
        with self.assertRaises(ValueError):
            e.insert(data,next(iter(data)),None)

    def test_scoring_equal_inputs(self):
        rows = stream()
        labels = {(s,t,v):'q0' if t=='a' else 'q5' for s,t,_,v,_ in rows}
        result = e.describe(rows,labels,'q5')
        self.assertEqual(result['counts_by_signature'],[[1,1],[1,1]])
        self.assertEqual(result['forced_max_correct'],2)
        with self.assertRaises(ValueError):
            e.describe(rows,{},'q5')

    def test_role_order(self):
        job = dict(session='s',tasks=['a','b'])
        out = e.labels(lambda name:[dict(job,bits=[0,5,3,0])],[job],'follow')
        self.assertEqual(out,{('s','a',1):'q0',('s','b',1):'q5',('s','a',2):'q3',('s','b',2):'q0'})

    def test_archive(self):
        output = e.report()
        self.assertEqual(output,json.loads((e.HERE/'endpoint96.json').read_bytes()))
        self.assertFalse(any(output['overlap'].values()))
        self.assertEqual(output['channel']['counts_by_signature'],[[432,432]]*2)
        self.assertEqual(output['storage']['counts_by_signature'],[[128,128]]*4)
        for group in ('channel','storage'):
            for row in output[group]['classes'].values():
                self.assertGreater(row['min_lead_ns'],0)
                self.assertEqual(row['observations'],row['ambiguous_pair'])
                self.assertEqual(row['observations'],row['timely'])


if __name__=='__main__':
    unittest.main()
