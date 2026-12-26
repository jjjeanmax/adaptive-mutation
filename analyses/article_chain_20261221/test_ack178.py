"""Synthetic ordering tests plus aggregate checks. No access to private logs."""
from copy import deepcopy
import json
import unittest

import ack178 as a


def sample():
    task = dict(block=1,session='s',operation='o',task='t')
    recipient,client = [],[]
    for k in (1,2,3):
        data = dict(task,part=k,tick=k,payload_sha256=str(k))
        recipient.append(dict(data,event='part',seq=k+10,clock_id='r',perf_ns=1000*k))
        send = dict(data,event='send',seq=2*k,clock_id='c',action='attempt',perf_ns=9000+1000*k)
        client.append(send)
        client.append(dict(send,event='answer',status=200,seq=2*k+1,send_seq=2*k,ack_seq=k+10,
                           perf_ns=send['perf_ns']+10,recipient_clock_id='r'))
    return client,recipient,task


class Ack(unittest.TestCase):
    def test_distinct_origins_and_shift(self):
        bounds = a.offset(350,200,5_000_000,5_000_060)
        self.assertEqual(bounds,(90,150))
        self.assertEqual(a.offset(450,300,0,60),bounds)
        self.assertEqual(a.classify(bounds,10),'prior')
        with self.assertRaises(ValueError):
            a.offset(350,200,100,99)

    def test_strict_and_ambiguous(self):
        for value,want in (((401,700),'prior'),((400,700),'unknown'),
                           ((-500,-200),'unknown'),((-500,-201),'later'),
                           ((-1,400),'unknown')):
            self.assertEqual(a.classify(value,100),want)
        self.assertEqual(a.classify((0,0),0),'unknown')
        with self.assertRaises(ValueError):
            a.classify((1,2),-1)

    def test_matching(self):
        c,r,d = sample()
        self.assertEqual(a.joined(c,r,d),[(1000,10000,10010),(2000,11000,11010),(3000,12000,12010)])
        for kw in (dict(ack_seq=12),dict(send_seq=4),dict(operation='other'),dict(status=410),
                   dict(recipient_clock_id='c'),dict(part=3),dict(task='other')):
            copy = deepcopy(c)
            copy[1].update(kw)
            with self.assertRaises(ValueError):
                a.joined(copy,r,d)
        r[0]['payload_sha256'] = 'mismatch'
        with self.assertRaises(ValueError):
            a.joined(c,r,d)

    def test_incomplete_knowledge_not_reported_as_ongoing(self):
        stamps = dict(cut=3000,snapshot=3100)
        rows = (stamps,a.joined(*sample()))
        output = a.summarize([dict(A=rows,B=rows)],0)
        self.assertEqual(output['cut']['by_block'],{'Aunknown_Bunknown':1})
        self.assertEqual(output['snapshot']['by_block'],{'A3_B3':1})

    def test_known_aggregate(self):
        saved = json.loads((a.HERE/'ack178.json').read_bytes())
        self.assertEqual(saved['source'],a.TRIAL)
        self.assertIsNone(saved['controller_receipt_ns'])
        self.assertEqual(saved['blocks'],144)
        self.assertEqual(saved['cut_ns'],800_000_000)
        groups = saved['per_stamp_ns']
        self.assertEqual(set(groups),{'0','100','100000'})
        for value in groups.values():
            for kind,before,after in [('cut',95750500,609732600),('snapshot',118480700,553419500)]:
                x = value[kind]
                self.assertEqual(x['by_block'],{'A2_B2':72,'A2_B3':72})
                self.assertEqual(x['counts'],{'prior':648,'later':216,'unknown':0})
                self.assertEqual((x['min_prior_ns'],x['min_later_ns']),(before,after))
