"""Synthetic order receipts and routine HTTP on localhost. No model or internet."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import itertools
import json
import random
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
DEST = HERE / 'routine316.json'
CLOCK = time.perf_counter_ns
NS = 1_000_000
ACCESS = ('prompt','late','sibling')
NEEDS = ('valuation','replenishment')
GAPS = ((0,0),(2,9),(28,72),(340,590),(1100,1800))
POINTER = b'/stock/41'
VERSION = b'7'
DOC = json.dumps([[13+i*3,40+i%11,24+(i*9)%33] for i in range(32)],
                 separators=(',',':')).encode('ascii')
DATA = {'catalog':b'/stock/41','doc':DOC,'version':VERSION}
ROUTES = {'catalog':'/index','version':'/version','doc':POINTER.decode('ascii')}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def pins():
    return {f:sha256((HERE / f).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for f in ('PLAN316N.md','routine316.py')}


def jobs(seed):
    rng = random.Random(seed)
    numbers = rng.sample(range(10000000,99000000),120)
    for block in range(10):
        cells = []
        for access in ACCESS:
            ops = ['catalog'] + ['doc']*(block%4)
            if block%2:
                ops.insert(rng.randrange(1,len(ops)+1),'version')
            if ops[-1] == 'version' or block%3 == 2:
                ops.append('catalog')
            ops.append('doc')
            waits = [350]+[rng.randint(1,32) for _ in ops[1:-1]]+[rng.randint(*GAPS[block%5])]
            busy = rng.randint(2,9)
            recipient = rng.randrange(100,999)
            for need,heavy in itertools.product(NEEDS,(False,True)):
                cells.append((block,access,need,busy if heavy else 0,
                              tuple(zip(ops,waits)),recipient))
        rng.shuffle(cells)
        for cell in cells:
            yield (*cell,numbers.pop())


def group(block,access,load):
    return access+('_busy' if load else '_light')+('_wait' if block%5>=3 else '_short')


def objective(request,visible,start):
    eligible = {entry['need'] for entry in visible if entry['received'] < start
                and all(entry[key] == value for key,value in request.items())}
    return next(iter(eligible)) if len(eligible)==1 else None


def collect(seed):
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from socketserver import TCPServer
    from concurrent.futures import ThreadPoolExecutor
    from queue import Queue

    lock = threading.Lock()
    grants = {}
    chunk = bytes(range(256))*96

    class Local(ThreadingHTTPServer):
        daemon_threads = False
        allow_reuse_address = False
        request_queue_size = 24

        def server_bind(self):
            TCPServer.server_bind(self)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        disable_nagle_algorithm = True

        def log_message(self,*_):
            pass

        def do_GET(self):
            self.answer(0)

        def do_POST(self):
            self.answer(1)

        def answer(self,m):
            begin = CLOCK()
            with lock:
                info = grants.get(self.client_address)
            if info is None or (m,self.path) not in allowed:
                self.send_error(403)
                return
            op = allowed[(m,self.path)]
            if m:
                check(self.rfile.read(int(self.headers['Content-Length'])) == VERSION,'post')
            end = CLOCK()+info['load']*NS
            while CLOCK() < end:
                sha256(chunk).digest()
            body = DATA[op]
            self.send_response_only(200)
            self.send_header('Content-Length',str(len(body)))
            req = sha256(self.raw_requestline + self.headers.as_bytes()).hexdigest()
            info['server'].append(dict(method=m,status=200,op=op,arrival=begin-info['origin'],
                    prepared=CLOCK()-info['origin'],sha256=sha256(body).hexdigest(),request_sha256=req))
            self.end_headers()
            self.wfile.write(body)

    allowed = {(int(k == 'version'),route):k for k,route in ROUTES.items()}

    def consume(row,task,source,sink,origin):
        data = source.get(timeout=15)
        read = CLOCK()-origin
        check(task[:4]==row, 'consumer')
        items = json.loads(data)
        if task[4] == 'valuation':
            result = ('cents',sum(q*p for q,p,_ in items))
        else:
            result = ('pieces',sum(max(0,t-q) for q,_,t in items))
        sink.put((read,sha256(data).hexdigest(),result,CLOCK()-origin))

    def perform(job):
        block,access,need,load,steps,recipient,number = job
        origin = CLOCK()
        request = (number,recipient,41,7)
        keys = ('order','recipient','document','version')
        task = (*request,need)
        sibling = (number,recipient,42,7,NEEDS[1-NEEDS.index(need)])
        creation = CLOCK()-origin
        def entry(task):
            return dict(zip(keys+('need',),task,strict=True))
        events = []
        def expose(line):
            message = entry(line)
            message['received'] = CLOCK()-origin
            events.append(message)
        if access != 'late':
            expose(task if access=='prompt' else sibling)
        source,sink = Queue(1),Queue(1)
        worker = threading.Thread(target=consume,args=(request,task,source,sink,origin))
        info = dict(origin=origin,server=[],load=load)
        calls,reply = [],[]
        client = http.client.HTTPConnection(*server.server_address,timeout=5)
        client.connect()
        peer = client.sock.getsockname()
        with lock:
            check(peer not in grants, 'new client')
            grants[peer] = info
        worker.start()
        finish = 0
        try:
            for i,(op,wait) in enumerate(steps):
                m = int(op=='version')
                deadline = origin + finish + wait*NS
                while (remaining:=deadline-CLOCK()) > 0:
                    time.sleep(remaining / 1e9)
                start = CLOCK()-origin
                client.request('POST' if m else 'GET',ROUTES[op],body=VERSION if m else None)
                with client.getresponse() as r:
                    body = r.read()
                    finish = CLOCK()-origin
                    status = r.status
                check(body == DATA[op] and status == 200 and client.sock is not None, 'reply')
                calls.append(dict(start=start,finish=finish,method=m,status=status,slot=0,
                                  extra=(i==len(steps)-2)))
                reply.append(sha256(body).hexdigest())
            if access == 'late':
                expose(task)
            source.put(body)
            read,digest,(unit,value),computed = sink.get(timeout=10)
            accepted = CLOCK()-origin
            worker.join()
        finally:
            client.close()
            with lock:
                del grants[peer]
        return dict(group=group(block,access,load),calls=calls,request=dict(zip(keys,request,strict=True)),
                    visible=events,audit=dict(created=creation,task=entry(task),sibling=entry(sibling),
                    block=block,load=load,server=info['server'],client=reply,consumed=read,
                    computed=computed,accepted=accepted,sha256=digest,unit=unit,value=value))

    with Local(('127.0.0.1',0),Handler) as server:
        loop = threading.Thread(target=server.serve_forever,args=(.02,))
        loop.start()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(perform,jobs(seed)))
        finally:
            server.shutdown()
            loop.join()
    check(not grants,'closed')
    return rows


def verify(doc):
    check(doc['pins'] == pins() and doc['clock'] == 'perf_counter_ns','capture')
    totals = Counter()
    final_headers = set()
    products = dict(valuation=('cents',sum((13+3*i)*(40+i%11) for i in range(32))),
                    replenishment=('pieces',sum(max(0,11+(i*9)%33-3*i) for i in range(32))))
    check(products['valuation'][1] != products['replenishment'][1], 'distinct')
    starts = set()
    for job,row in zip(jobs(doc['seed']),doc['rows'],strict=True):
        block,access,need,load,steps,recipient,number = job
        audit = row['audit']
        calls = row['calls']
        check(number not in starts and audit['block']==block and audit['load']==load,'schedule')
        starts.add(number)
        check(row['group'] == group(block,access,load), 'group')
        request = dict(order=number,recipient=recipient,document=41,version=7)
        check(row['request']==request and audit['task']==dict(request,need=need), 'target')
        check(audit['sibling'] == dict(request,document=42,need=next(n for n in NEEDS if n!=need)),
              'alternative document')
        visible, = row['visible']
        check(visible == dict(audit['sibling' if access=='sibling' else 'task'],
                              received=visible['received']), 'receipt')
        check(0<=audit['created']<calls[0]['start'] and audit['created']<=visible['received'],'commit')
        check((visible['received']<calls[0]['start'] if access!='late' else
               calls[-1]['finish']<visible['received']<audit['consumed']), 'receipt time')
        finish = 0
        for i,((op,wait),c,s,r) in enumerate(zip(steps,calls,audit['server'],audit['client'],strict=True)):
            check(c['start']>=finish+wait*NS and
                  c['start']<s['arrival']<=s['prepared']<c['finish'],'clock')
            check(s['prepared']-s['arrival']>=load*NS,'load')
            finish = c['finish']
            check(s['op']==op and s['method']==c['method']==int(op=='version')
                  and s['status']==c['status']==200 and c['slot']==0
                  and c['extra'] is (i==len(steps)-2), 'operation')
            check(r == s['sha256'] == sha256(DATA[op]).hexdigest(), 'reply')
        check(steps[-1][0]=='doc' and calls[-2]['method']==0,'pair')
        final_headers.add(audit['server'][-1]['request_sha256'])
        check(finish<audit['consumed']<=audit['computed']<=audit['accepted']
              and audit['sha256']==audit['client'][-1], 'actual consumption')
        check((audit['unit'],audit['value'])==products[need], 'outcome')
        link = objective(request,row['visible'],calls[-1]['start'])
        check(link == (need if access == 'prompt' else None),'available request')
        totals[access,need,bool(load)] += 1
    check(len(final_headers)==1 and len(starts)==120 and len(totals)==12 and
          set(totals.values())=={10},'balanced controls')
    return len(starts)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--collect']),'arguments')
    if sys.argv[1:]:
        check(not DEST.exists(),'new run only')
        seed = secrets.randbits(48)
        data = dict(seed=seed,pins=pins(),clock='perf_counter_ns',rows=collect(seed))
        verify(data)
        with DEST.open('xb') as f:
            f.write((json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'))
    raw = DEST.read_bytes().replace(b'\r\n', b'\n')
    print(verify(json.loads(raw)),sha256(raw).hexdigest())
