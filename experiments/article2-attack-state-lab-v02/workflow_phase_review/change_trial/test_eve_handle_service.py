"""Local pipe contract tests of the synthetic service and its final read-back."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


SCRIPT = Path(__file__).resolve().with_name('eve_handle_service.py')
CMD = [sys.executable,'-I','-B','-u',str(SCRIPT)]


def uid():
    return uuid4().hex


def requests():
    for i in range(256):
        session,tasks = uid(),[uid(),uid()]
        for version in (1,2):
            ops = [uid(),uid()]
            for part in (1,2,3):
                data = bytes(range(64*(part-1),64*part)).hex()
                for j in (0,1):
                    yield dict(index=i,slot=2*(version-1)+j,session=session,task=tasks[j],
                               version=version,operation=ops[j],part=part,nonce=uid(),data=data)


def run(folder,batch):
    raw = b''.join(r if isinstance(r,bytes) else json.dumps(r).encode()+b'\n' for r in batch)
    return subprocess.run(CMD,cwd=folder,input=raw,capture_output=True,timeout=45)


class HandleServiceTests(unittest.TestCase):
    def test_complete_plan_three_pages_and_committed_results(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            batch = list(requests())
            output = run(folder,batch)
            self.assertEqual((output.returncode,output.stderr),(0,b''))
            seal,rest = output.stdout.split(b'\n',1)
            raw = (root/'service_plan.jsonl').read_bytes()
            self.assertEqual(json.loads(seal),dict(service_sha256=sha256(raw).hexdigest()))
            plan = list(map(json.loads,raw.splitlines()))
            self.assertEqual([r['index'] for r in plan],list(range(256)))
            fields = ('items','access','channel','content')
            def field(mode):
                return 'content' if mode in ('lookup','storage') else mode
            self.assertCountEqual([tuple(map(field,r['mode'])) for r in plan],product(fields,repeat=4))
            self.assertEqual(Counter(m for r in plan for m in r['mode']),
                             dict(items=256,access=256,channel=256,lookup=128,storage=128))
            self.assertEqual(rest,(root/'journal.jsonl').read_bytes())
            final = (root/'service_final.jsonl').read_bytes()
            self.assertEqual(len(final.splitlines()),3072)
            previous = -1
            channels,objects,hits,sessions = set(),set(),{},{}
            for seq,(req,packet,line) in enumerate(zip(batch,rest.splitlines(),final.splitlines(),strict=True),1):
                row = json.loads(packet)
                stamp = row['local_ns']
                self.assertGreater(stamp,previous)
                previous = stamp
                mode = plan[req['index']]['mode'][req['slot']]
                page = bytes.fromhex(req['data'])
                op = req['operation']
                access = items = channel = None
                query = matches = stored = oid = use = audit = None
                fragment = page[:4]
                if mode=='items':
                    items = ['entry-a','entry-b']
                elif mode=='access':
                    access = int(op[-1],16)%2==0
                elif mode=='channel':
                    channel = row['request']['channel']
                    self.assertRegex(channel,r'^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$')
                    if req['part']==1:
                        self.assertNotIn(channel,channels)
                        channels.add(channel)
                else:
                    items = ['file']
                    if mode=='lookup':
                        query = fragment.hex()
                        matches = row['use']['matches']
                        self.assertEqual(len(matches),1)
                        self.assertEqual(hits.setdefault(query,matches),matches)
                    else:
                        fragment = page[12:16]
                        stored = fragment.hex()
                        oid = row['use']['object_id']
                        self.assertNotIn(oid,objects)
                        objects.add(oid)
                    digest = sha256(fragment).hexdigest()
                    use = dict(query_digest=digest if query else None,matches=matches,
                               stored_digest=digest if stored else None,object_id=oid)
                    audit = dict(input_digest=digest,found_ids=matches,write_id=oid)
                common = dict(id=op,src='rim' if mode=='items' else 'inside',
                              dst='source' if items==['file'] else 'store',channel=channel)
                request = dict(common,fields=[field(mode)])
                result = dict(common,items=items,access=access)
                if req['part']==1:
                    sessions[op] = request,result
                self.assertEqual(sessions[op],(request,result))
                identity = {k:v for k,v in req.items() if k not in ('nonce','data')}
                identity.update(request=request,result=result,seq=seq,fragment=fragment.hex())
                self.assertEqual(row,dict(identity,nonce=req['nonce'],local_ns=stamp,use=use,audit=audit))
                self.assertEqual(json.loads(line),dict(identity,query_key=query,matches=matches,
                                                      stored_bytes=stored,object_id=oid))
            self.assertEqual((len(channels),len(objects),len(hits),len(sessions)),(256,384,3,1024))
            self.assertEqual(run(folder,[]).returncode,1)
            self.assertEqual((root/'service_final.jsonl').read_bytes(),final)

    def test_invalid_or_incomplete_runs_never_publish_final(self):
        it = requests()
        batch = [next(it) for _ in range(13)]
        for pos,change in ((0,dict(mode='items')),(0,dict(expected='local')),(0,dict(version=True)),
                           (0,dict(data='00'*64)),(1,dict(slot=0)),(1,dict(task=batch[0]['task'])),
                           (1,dict(nonce=batch[0]['nonce'])),(2,dict(operation=batch[1]['operation'])),
                           (2,dict(part=3)),(6,dict(operation=batch[0]['operation'])),
                           (6,dict(task=uid())),(12,dict(session=batch[0]['session'])),
                           (2,b'{"index":0,"index":0}\n'),(3,b'{}'),(12,None)):
            with self.subTest(pos=pos,change=change),TemporaryDirectory() as folder:
                tail = [] if change is None else [change if type(change) is bytes else dict(batch[pos],**change)]
                output = run(folder,batch[:pos]+tail)
                self.assertEqual((output.returncode,output.stderr),(1,b''))
                self.assertEqual(len(output.stdout.splitlines()),pos+1)
                self.assertFalse((Path(folder)/'service_final.jsonl').exists())
