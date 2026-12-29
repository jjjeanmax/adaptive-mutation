"""Held-out benign HTTP reads. Local, artificial content. No model or training."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import random
import secrets
import sys
import time

HERE = Path(__file__).resolve().parent
DEST = HERE / 'routine313c.json'
MS = 1_000_000
CLOCK = time.perf_counter_ns


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(payload):
    return sha256(payload).hexdigest()


def pins():
    return {f:digest((HERE/f).read_bytes().replace(b'\r\n',b'\n'))
            for f in ('CONTROL313C.md','routine313c.py')}


def jobs(seed):
    rng = random.Random(seed)
    for block in range(32):
        order = [(restricted,slow) for restricted in (False,True) for slow in (False,True)]
        rng.shuffle(order)
        for restricted,slow in order:
            prefix = [rng.randrange(330,490)]
            if restricted:
                prefix += [rng.randrange(32,115),rng.randrange(32,115),rng.randrange(625,955)]
            prefix.append(rng.randrange(1,24))
            lo,hi = ((4800,16800) if slow else (200,1950))
            delay = [rng.randrange(lo,hi) for _ in prefix]
            yield dict(block=block, group=('denied' if restricted else 'direct')+
                       ('_long' if slow else '_short'), gaps_ms=prefix, delay_us=delay)


def wait(until):
    while True:
        remain = until-CLOCK()
        if remain<=0:
            return
        time.sleep(remain / 1e9)


def measure(seed):
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

    tasks = list(jobs(seed))
    active = {}
    lock = threading.Lock()
    documents = {}
    for block in range(32):
        documents[block] = (b'/document/'+str(block).encode('ascii'),
                            bytes((11*block+19*i+i//17)&255 for i in range(4096)))
    # Internal route IDs never leave the service and do not enter a model.
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):
            pass

        def do_GET(self):
            begin = CLOCK()
            token = self.headers.get('X-Local-Call','')
            with lock:
                job = active.pop(token,None)
            if job is None:
                self.send_error(404)
                return
            t0, block, number, delay, journal = job
            pointer,data = documents[block]
            route = {'/index':0,pointer.decode('ascii'):1,'/optional-a':2,
                     '/optional-b':3,'/summary':4}.get(self.path,-1)
            permissions = {0:'reader',1:'reader',2:'owner',3:'owner',4:'reader'}
            if permissions.get(route)!='reader':
                status,body = 403,b''
            else:
                status,body = 200,{0:pointer,1:data,4:b'ready'}[route]
            wait(begin+delay*1000)
            journal.append(dict(seq=number,kind=route,status=status,received=begin-t0,
                                bytes=len(body),sha256=digest(body),ready=CLOCK()-t0))
            self.send_response(status)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Connection','close')
            self.end_headers()
            self.wfile.write(body)

    class Local(ThreadingHTTPServer):
        request_queue_size = 24
        allow_reuse_address = False
        daemon_threads = False

    def task(plan):
        origin = CLOCK()
        block = plan['block']
        log, calls, receipts = [], [], []
        def read(path, extra=False):
            index = len(calls)
            token = secrets.token_hex(16)
            with lock:
                check(token not in active,'duplicate')
                active[token] = origin,block,index,plan['delay_us'][index],log
            wait(origin+(calls[-1]['finish'] if calls else 0)+plan['gaps_ms'][index]*MS)
            start = CLOCK()-origin
            conn = http.client.HTTPConnection(*server.server_address,timeout=5)
            try:
                conn.request('GET',path,headers={'X-Local-Call':token,'Connection':'close'})
                with conn.getresponse() as response:
                    body = response.read()
                    finish = CLOCK()-origin
                    status = response.status
            finally:
                conn.close()
            calls.append(dict(start=start,finish=finish,method=0,slot=0,status=status,extra=extra))
            receipts.append(dict(bytes=len(body),sha256=digest(body)))
            return body

        if plan['group'].startswith('denied'):
            for path in ('/optional-a','/optional-b','/summary'):
                read(path)
        key = read('/index',extra=True)
        check(key==documents[block][0],'invalid target')
        check(read(key.decode('ascii'))==documents[block][1],'document')
        return dict(plan,calls=calls,server=log,receipts=receipts)

    with Local(('127.0.0.1',0),Handler) as server:
        loop = threading.Thread(target=server.serve_forever,args=(.02,))
        loop.start()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(task,tasks))
        finally:
            server.shutdown()
            loop.join()
    check(not active,'unmatched calls')
    return rows


def verify(doc):
    check(doc['pins']==pins() and doc['platform']=='win32','protocol')
    totals = Counter()
    seen = set()
    durations = []
    for plan,row in zip(jobs(doc['seed']),doc['rows'],strict=True):
        check(all(row[k]==v for k,v in plan.items()),'schedule')
        block,group = plan['block'],plan['group']
        check((block,group) not in seen,'duplicate group')
        seen.add((block,group))
        totals[group]+=1
        kinds = [2,3,4,0,1] if group.startswith('denied') else [0,1]
        target = bytes((block*11+n*19+divmod(n,17)[0])%256 for n in range(4096))
        expected = [('/document/%d'%block).encode('ascii'),target,b'',b'',b'ready']
        previous = 0
        for seq,(k,c,s,r) in enumerate(zip(kinds,row['calls'],row['server'],row['receipts'],strict=True)):
            check(c['slot']==0 and c['method']==0 and c['extra'] is (k==0),'call type')
            check(s['seq']==seq and s['kind']==k,'audit key')
            check(c['status']==s['status']==(403 if k in (2,3) else 200),'status')
            check(s['sha256']==r['sha256']==digest(expected[k]),'content')
            check(s['bytes']==r['bytes']==len(expected[k]),'length')
            check(c['start']-previous>=plan['gaps_ms'][seq]*MS,'gap')
            check(c['start']<s['received']<s['ready']<c['finish'],'clock')
            check(s['ready']-s['received']>=plan['delay_us'][seq]*1000,'service wait')
            previous = c['finish']
            durations.append(previous-c['start'])
        if len(kinds)==5:
            check(row['calls'][-1]['start']-row['calls'][0]['start']<2000*MS,'two second window')
    check(len(totals)==4 and set(totals.values())=={32} and len(durations)==448,'population')
    return dict(groups=dict(totals),calls=len(durations),min_ns=min(durations),max_ns=max(durations))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect']),'arguments')
    if sys.argv[1:]:
        check(not DEST.exists() and sys.platform=='win32','new Windows run only')
        signature = pins()
        seed = secrets.randbits(48)
        doc = dict(pins=signature,seed=seed,platform=sys.platform,clock='perf_counter_ns',
                   rows=measure(seed))
        verify(doc)
        sys.stdout.buffer.write((json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'))
    else:
        raw = DEST.read_bytes().replace(b'\r\n',b'\n')
        print(verify(json.loads(raw)),digest(raw))
