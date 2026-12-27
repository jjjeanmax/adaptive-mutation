"""Проверки очереди, отмены и повторного чтения архива 246Б."""
from base64 import b64decode
from copy import deepcopy
import json
import unittest
import zlib

import live246b as x
import score246b as s


class QueueTests(unittest.TestCase):
    def test_schedule(self):
        for r, profile, rev, roles in x.schedule(x.ROUNDS):
            self.assertEqual(len(roles),32)
            self.assertEqual(roles.count('active'),20)
            for k in x.KINDS[1:]:
                self.assertEqual(roles.count(k),3)

    def test_actual_payload(self):
        self.assertEqual(len(x.RAW),4096)
        self.assertEqual(x.numeric(x.RAW),x.REF)

    @unittest.skipUnless(x.DEST.exists(),'До основной серии')
    def test_archive(self):
        d = s.result()
        self.assertEqual(d,json.loads(s.OUT.read_bytes()))
        self.assertEqual(d['pairs'],3072)
        for profile in ('one','batch'):
            c=d['counts']
            self.assertEqual(c[profile+'_active']['total'],960)
            for k in x.KINDS[1:]:
                self.assertEqual(c[profile+'_'+k]['total'],144)
                self.assertEqual(c[profile+'_'+k]['used'],0)

    @unittest.skipUnless(x.DEST.exists(),'До основной серии')
    def test_reject_corruption(self):
        data = json.loads(zlib.decompress(b64decode(x.DEST.read_bytes())))
        data['rows']=data['rows'][:4]
        s.score(data,1)
        for name, value in (('start',0),('length',0),('used',[1,1]),('released',0),
                            ('observe',0),('done',0)):
            wrong=deepcopy(data)
            job=next(j for j in wrong['rows'][0]['blocks']['observed']['jobs']
                     if j['kind']=='revoke')
            job[name]=value
            with self.assertRaises(ValueError):
                s.score(wrong,1)


@unittest.skipUnless(x.NATIVE,'На этой машине не установлен модуль local230')
class CurrentObserver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model=x.CompactModel(json.loads((x.HERE/'model222.json').read_bytes()))

    def run_one(self,kind,late=False):
        job=x.Job(kind,0,self.model)
        w,m=x.SimpleQueue(),x.SimpleQueue()
        job.post(w,m)
        self.assertIs(w.get_nowait(),job)
        self.assertIs(m.get_nowait(),job)
        if not late:
            job.estimate()
        job.perform({})
        if late:
            job.estimate()
        job.finish()
        return job.stats

    def test_issued_revoked(self):
        for k in ('closed','revoke','other'):
            t=self.run_one(k)
            self.assertIsNotNone(t['received'])
            self.assertEqual(tuple(t['taken']),x.UNKNOWN)
            self.assertEqual(tuple(t['used']),x.UNKNOWN)
            self.assertFalse(t['live'])

    def test_no_wait(self):
        for k in x.KINDS:
            t=self.run_one(k,True)
            self.assertIsNone(t['received'])
            self.assertEqual(tuple(t['used']),x.UNKNOWN)
            self.assertLessEqual(t['done'],t['emit'])

    def test_cold(self):
        t=self.run_one('first')
        self.assertEqual(tuple(t['proposed'][:2]),x.UNKNOWN)
        self.assertEqual(tuple(t['used']),x.UNKNOWN)


if __name__=='__main__':
    unittest.main()
