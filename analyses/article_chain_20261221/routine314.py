"""Synthetic local HTTP load. No model, personal data or external services."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import random
import secrets
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
DEST = HERE/'routine314.json'
MS = 1_000_000
CLOCK = time.perf_counter_ns
WIDTH = 2000*MS
SIZES = ((18,25),(36,45),(60,74),(98,122))


def check(ok, label):
    if not ok:
        raise ValueError(label)


def pins():
    return {f:sha256((HERE/f).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in ('CONTROL314.md','routine314.py')}


def jobs(seed):
    source = random.Random(seed)
    for block in range(8):
        conditions = [(i,mix) for i in range(4) for mix in (False,True)]
        source.shuffle(conditions)
        for group,mix in conditions:
            initial = (group+1+block%3)%4
            yield block,initial,group,mix,source.getrandbits(44)


def schedule(job):
    block,initial,group,mix,seed = job
    rng = random.Random(seed)
    entries = []
    for window,level in enumerate((initial,group)):
        count = rng.randint(*SIZES[level])
        weights = [rng.randint(85,115) if not mix else
                   rng.choice([8,15,30,65,125,275]) for _ in range(count)]
        total = sum(weights)
        room = WIDTH-rng.randint(3,22)*MS if window else WIDTH
        pos = 0
        for w in weights:
            offset = 350*MS+window*WIDTH+(pos*room)//total
            entries.append((offset,int(rng.randrange(5)==0),rng.randrange(8)))
            pos += w
        if not window:
            pivot = count
        else:
            entries[-1] = (350*MS+WIDTH+room,0,entries[-1][2])
    entries.append((350*MS+2*WIDTH,0,rng.randrange(8)))
    return entries,pivot


def add(h,i,m,status,body):
    h.update(struct.pack('<IBHI',i,m,status,len(body)))
    h.update(body)


def collect(seed):
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from concurrent.futures import ThreadPoolExecutor

    lock = threading.Lock()
    readers = {}
    objects = {'/part/%d'%i:bytes((n*31+i*11)%256 for n in range(1024)) for i in range(8)}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        disable_nagle_algorithm = True

        def log_message(self,*_):
            pass

        def do_GET(self):
            self.serve(0)

        def do_POST(self):
            self.serve(1)

        def serve(self, method):
            tick = CLOCK()
            with lock:
                reader = readers.get(self.headers.get('X-Grant',''))
            if not reader or method not in reader['permissions'] or self.path not in objects:
                self.send_error(403)
                return
            raw = objects[self.path]
            body = bytes([sum(raw)%251]) if method else raw
            log = reader['arrival']
            add(reader['hash'],len(log),method,200,body)
            log.append(tick-reader['origin'])
            self.send_response(200)
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Server(ThreadingHTTPServer):
        request_queue_size = 24
        daemon_threads = False
        allow_reuse_address = False

    def request_series(job):
        planned,pivot = schedule(job)
        grant = secrets.token_hex(16)
        reply = sha256()
        calls = []
        client = http.client.HTTPConnection(*server.server_address,timeout=5)
        entry = dict(permissions=(0,1),hash=sha256(),arrival=[],origin=CLOCK())
        origin = entry['origin']
        with lock:
            check(grant not in readers,'unique')
            readers[grant] = entry
        try:
            for i,(offset,m,k) in enumerate(planned):
                target = origin+offset
                while True:
                    remain = target-CLOCK()
                    if remain<=0:
                        break
                    time.sleep(remain/1e9)
                start = CLOCK()-origin
                client.request(('GET','POST')[m],'/part/%d'%k,headers={'X-Grant':grant})
                with client.getresponse() as r:
                    body = r.read()
                    finish = CLOCK()-origin
                    status = r.status
                add(reply,i,m,status,body)
                calls.append(dict(start=start,finish=finish,method=m,slot=0,status=status,extra=False))
        finally:
            client.close()
            with lock:
                del readers[grant]
        group = bucket(calls,len(calls)-1)+('_mixed' if job[3] else '_short')
        return dict(group=group,pivot=pivot,calls=calls,received=entry['arrival'],
                    client_sha256=reply.hexdigest(),server_sha256=entry['hash'].hexdigest())

    with Server(('127.0.0.1',0),Handler) as server:
        loop = threading.Thread(target=server.serve_forever,args=(.02,))
        loop.start()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(request_series,jobs(seed)))
        finally:
            server.shutdown()
            loop.join()
    check(not readers,'closed')
    return rows


def density(calls,i):
    end = calls[i]['start']
    return sum(end-WIDTH <= c['start'] < end for c in calls[:i])


def bucket(calls,i):
    value = density(calls,i)
    return ('low' if value<30 else 'medium' if value<=50 else 'gap' if value<55
            else 'high' if value<=80 else 'dense')


def verify(doc):
    check(doc['pins']==pins() and doc['platform']=='win32','protocol')
    totals,changes = Counter(), Counter()
    count = 0
    expected = [bytes(divmod(i*11+n*31,256)[1] for n in range(1024)) for i in range(8)]
    for job,row in zip(jobs(doc['seed']),doc['rows'],strict=True):
        planned,pivot = schedule(job)
        calls = row['calls']
        check(pivot==row['pivot'],'pivot')
        h,previous = sha256(),0
        for i,((offset,m,k),c,t) in enumerate(zip(planned,calls,row['received'],strict=True)):
            check(c['method']==m and c['status']==200 and c['slot']==0 and c['extra'] is False,
                  'input')
            check(c['start']>=offset and previous<c['start']<t<c['finish'],'clock')
            body = expected[k] if not m else (sum(expected[k])%251).to_bytes(1,'little')
            h.update(struct.pack('<IBHI',i,m,200,len(body))+body)
            previous = c['finish']
        check(h.hexdigest()==row['client_sha256']==row['server_sha256'],'replies')
        check(calls[-1]['method']==calls[-2]['method']==0,'pair')
        first,final = bucket(calls,pivot),bucket(calls,len(calls)-1)
        check(row['group']==final+('_mixed' if job[3] else '_short'),'observed group')
        changes[(first,final)] += 1
        totals[row['group']] += 1
        count += len(calls)
    check(sum(totals.values())==64,'jobs')
    return dict(groups=dict(totals),shifts=dict(changes),calls=count)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect']),'arguments')
    if sys.argv[1:]:
        check(not DEST.exists() and sys.platform=='win32','new Windows run only')
        signature = pins()
        seed = secrets.randbits(48)
        doc = dict(pins=signature,seed=seed,platform=sys.platform,clock='perf_counter_ns',
                   rows=collect(seed))
        verify(doc)
        with DEST.open('xb') as f:
            f.write((json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'))
    raw = DEST.read_bytes().replace(b'\r\n',b'\n')
    print(verify(json.loads(raw)),sha256(raw).hexdigest())
