"""Independent routine HTTP pair, two temporary loopback ports. Default mode offline."""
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
DEST = HERE / 'routine315b.json'
CLOCK = time.perf_counter_ns
NS = 1_000_000
HOST = '127.0.0.1'
DOC = '/document'
VERSION = b'edition-3'
PAGE = VERSION + b'\n' + bytes(range(128))*27


def check(ok, label):
    if not ok:
        raise ValueError(label)


def pins():
    return {f: sha256((HERE / f).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for f in ('CONTROL315B.md','routine315b.py')}


def jobs(seed):
    rng = random.Random(seed)
    for block in range(20):
        cells = list(itertools.product((False,True),repeat=3))
        rng.shuffle(cells)
        for i,(pointer,wait,busy) in enumerate(cells):
            gap = rng.randint(2,11) if wait else 0
            load = rng.randint(3,17) if busy else 0
            yield block*8+i,pointer,gap,load,rng.randint(330,510)


def label(pointer, gap, load):
    return '_'.join(('pointer' if pointer else 'known',
                     'pause' if gap else 'immediate',
                     'busy' if load else 'light'))


def until(deadline):
    while (remaining := deadline - CLOCK()) > 0:
        time.sleep(remaining / 1e9)


def collect(seed):
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from socketserver import TCPServer
    from concurrent.futures import ThreadPoolExecutor
    from urllib.parse import urlsplit

    lock = threading.Lock()
    grants = {}
    chunk = bytes(range(256))*128

    class Local(ThreadingHTTPServer):
        daemon_threads = False
        allow_reuse_address = False
        request_queue_size = 16

        def server_bind(self):
            TCPServer.server_bind(self)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        disable_nagle_algorithm = True

        def log_message(self,*_):
            pass

        def do_GET(self):
            tick = CLOCK()
            stage = self.server.stage
            with lock:
                task = grants.get(self.headers.get('X-Grant',''))
                allowed = (task and task['next'] == stage and task['paths'][stage] == self.path
                           and self.client_address[0] == HOST)
                if allowed:
                    task['next'] = -1
            if not allowed:
                self.send_error(403)
                return
            body = PAGE
            rounds = 0
            if stage == 0:
                deadline = CLOCK()+task['load']*NS
                while True:
                    sha256(chunk).digest()
                    rounds += 1
                    if CLOCK() >= deadline:
                        break
                body = endpoint.encode('ascii') if task['pointer'] else VERSION
            digest = sha256(body).hexdigest()
            self.send_response(200)
            self.send_header('X-Task',str(task['number']))
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Connection','close')
            with lock:
                task['trace'].append(dict(number=task['number'],stage=stage,
                    port=self.server.server_address[1],path=self.path,arrival=tick-task['origin'],
                    prepared=CLOCK()-task['origin'],rounds=rounds,status=200,sha256=digest))
                task['next'] = stage + 1
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

    def perform(job):
        number,pointer,gap,load,initial = job
        grant = secrets.token_hex(18)
        paths = ('/pointer' if pointer else '/version', DOC)
        entry = dict(number=number,pointer=pointer,load=load,paths=paths,next=0,trace=[])
        target = None if pointer else endpoint
        with lock:
            check(grant not in grants,'grant')
            grants[grant] = entry
        calls, replies = [], []
        origin = entry['origin'] = CLOCK()
        try:
            until(origin + initial*NS)
            for stage in range(2):
                if stage:
                    dest = urlsplit(target)
                    check(target == endpoint and dest.scheme == 'http' and dest.hostname == HOST
                          and dest.port == ports[1] and dest.path == DOC, 'allowed destination')
                    port,path = dest.port,dest.path
                    if gap:
                        until(origin + calls[0]['finish'] + gap*NS)
                else:
                    port,path = ports[0],paths[0]
                client = http.client.HTTPConnection(HOST,port,timeout=5)
                try:
                    start = CLOCK()-origin
                    client.request('GET',path,headers={'X-Grant':grant})
                    with client.getresponse() as r:
                        body = r.read()
                        finish = CLOCK()-origin
                        status = r.status
                        echoed = int(r.headers['X-Task'])
                finally:
                    client.close()
                check(status == 200 and echoed == number,'accepted')
                if stage:
                    check(body == PAGE,'page')
                elif pointer:
                    target = body.decode('ascii')
                else:
                    check(body == VERSION,'version')
                calls.append(dict(start=start,finish=finish,method=0,status=status,slot=0,extra=not stage))
                replies.append(dict(number=echoed,port=port,path=path,sha256=sha256(body).hexdigest()))
        finally:
            with lock:
                del grants[grant]
        check(entry['next'] == 2, 'both served')
        return dict(group=label(pointer,gap,load),calls=calls,client=replies,server=entry['trace'])

    with Local((HOST,0),Handler) as first, Local((HOST,0),Handler) as second:
        services = first,second
        ports = [s.server_address[1] for s in services]
        endpoint = f'http://{HOST}:{ports[1]}{DOC}'
        loops = []
        for stage,service in enumerate(services):
            service.stage = stage
            worker = threading.Thread(target=service.serve_forever,args=(.02,))
            worker.start()
            loops.append(worker)
        try:
            with ThreadPoolExecutor(max_workers=6) as pool:
                rows = list(pool.map(perform,jobs(seed)))
        finally:
            for service,worker in zip(services,loops,strict=True):
                service.shutdown()
                worker.join()
    check(not grants, 'closed')
    return ports,rows


def verify(doc):
    check(doc['pins'] == pins() and doc['platform'] == 'win32' and
          doc['clock'] == 'perf_counter_ns', 'pins')
    ports = doc['ports']
    check(len(ports) == len(set(ports)) == 2 and all(0<p<65536 for p in ports),'ports')
    totals = Counter()
    for job,row in zip(jobs(doc['seed']),doc['rows'],strict=True):
        number,pointer,gap,load,initial = job
        check(row['group'] == label(pointer,gap,load),'design')
        totals[row['group']] += 1
        finish = 0
        for stage,call,client,server in zip(range(2),row['calls'],row['client'],row['server'],strict=True):
            path = '/document' if stage else ('/pointer' if pointer else '/version')
            check(server['stage'] == stage and server['path'] == client['path'] == path
                  and server['number'] == client['number'] == number
                  and server['port'] == client['port'] == ports[stage], 'binding')
            check(call['method'] == call['slot'] == 0 and call['extra'] is (stage == 0)
                  and call['status'] == server['status'] == 200, 'operation')
            check(finish+(gap if stage else initial)*NS <= call['start'] < server['arrival']
                  <= server['prepared'] < call['finish'], 'clock')
            finish = call['finish']
            if stage:
                check(server['rounds'] == 0,'second service')
                body = b'edition-3\n' + bytes(n % 128 for n in range(3456))
            else:
                check(server['prepared']-server['arrival'] >= load*NS and server['rounds'] >= 1
                      and (load or server['rounds'] == 1), 'first service')
                body = (b'http://127.0.0.1:%d/document' % ports[1]) if pointer else b'edition-3'
            check(sha256(body).hexdigest() == client['sha256'] == server['sha256'], 'content')
    check(len(totals) == 8 and set(totals.values()) == {20}, 'targets')
    return dict(targets=sum(totals.values()),groups=dict(totals))


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--collect']),'arguments')
    if sys.argv[1:]:
        check(not DEST.exists() and sys.platform == 'win32','new Windows run only')
        seed = secrets.randbits(48)
        data = dict(seed=seed,pins=pins(),platform=sys.platform,clock='perf_counter_ns')
        data['ports'],data['rows'] = collect(seed)
        data['summary'] = verify(data)
        with DEST.open('xb') as f:
            f.write((json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'))
    raw = DEST.read_bytes().replace(b'\r\n',b'\n')
    doc = json.loads(raw)
    check(doc['summary'] == verify(doc),'summary')
    print(doc['summary']['targets'],sha256(raw).hexdigest())
