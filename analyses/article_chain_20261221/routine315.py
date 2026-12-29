"""Loopback HTTP, no replay, model or external dependencies. Default: verify only."""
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
DEST = HERE / 'routine315.json'
GROUPS = ('pointer', 'repeat', 'startup', 'confirm', 'switch', 'switch_index',
          'conflict', 'conflict_index')
SHORT = ((0, 2), (4, 25), (55, 170))
PAUSE = ((390, 740), (1250, 1850), (2450, 3350))
NS = 1_000_000
CLOCK = time.perf_counter_ns


def check(ok, label):
    if not ok:
        raise ValueError(label)


def pins():
    return {f: sha256((HERE / f).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for f in ('CONTROL315.md', 'routine315.py')}


def jobs(seed):
    rng = random.Random(seed)
    cells = [(s, p) for s in SHORT for p in PAUSE] * 2
    rng.shuffle(cells)
    for block, (short, pause) in enumerate(cells):
        names = list(GROUPS)
        rng.shuffle(names)
        for group in names:
            yield block, group, plan(group, short, pause, rng)


def plan(name, short, pause, rng):
    target = rng.randrange(16)
    prior = (target + rng.randint(1, 15)) % 16
    steps = []

    def step(kind, key, band=(1, 40)):
        wait = rng.randint(*(band if steps else (320, 570)))
        service = rng.choice((0, 0, 1, 2, 7, 11, 24))
        steps.append((kind, key, wait, service))

    gap = short
    if name == 'repeat':
        step('doc', target)
    elif name == 'pointer':
        step('index', target)
    elif name == 'startup':
        for _ in range(rng.randint(1, 4)):
            step('index', rng.randrange(16))
        step('index', target)
    elif name == 'confirm':
        step('confirm', target)
    else:
        for _ in range(rng.randint(1, 4)):
            step('doc', prior)
        if name.startswith('conflict'):
            step('stale', target)
        if name.endswith('_index'):
            step('index', target, pause)
        else:
            gap = pause
    step('doc', target, gap)
    return steps


def record(h, number, method, status, body):
    h.update(struct.pack('<IBHI', number, method, status, len(body)))
    h.update(body)


def collect(seed):
    import http.client
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from concurrent.futures import ThreadPoolExecutor

    store = {str(k): (k+27, bytes((i+7*k) % 256 for i in range(256+31*k)))
             for k in range(16)}
    clients = {}
    lock = threading.Lock()

    class Local(ThreadingHTTPServer):
        daemon_threads = False
        allow_reuse_address = False
        request_queue_size = 24

        def server_bind(self):
            # Bind by numeric IP only. Avoid HTTPServer's hostname lookup.
            from socketserver import TCPServer
            TCPServer.server_bind(self)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        disable_nagle_algorithm = True

        def log_message(self, *_):
            pass

        def do_GET(self):
            self.answer(0)

        def do_POST(self):
            self.answer(1)

        def answer(self, method):
            tick = CLOCK()
            with lock:
                client = clients.get(self.headers.get('X-Grant'))
            if not client or self.path not in client['allowed']:
                self.send_error(403)
                return
            _, action, key = self.path.split('/')
            version, data = store[key]
            status = 200
            if (method, action) == (0, 'doc'):
                body = data
            elif (method, action) == (0, 'index'):
                body = ('/doc/' + key).encode('ascii')
            elif (method, action) == (1, 'check'):
                if int(self.headers['X-Version']) != version:
                    status = 409
                body = str(version).encode('ascii')
            else:
                self.send_error(400)
                return
            idx = len(client['log'])
            delay = client['steps'][idx][3]
            if delay:
                time.sleep(delay / 1000)
            record(client['hash'], idx, method, status, body)
            client['log'].append([tick-client['origin'], CLOCK()-client['origin'], method, status])
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def perform(job):
        block, name, steps = job
        grant = secrets.token_hex(16)
        digest = sha256()
        calls = []
        client = http.client.HTTPConnection(*server.server_address, timeout=5)
        entry = dict(allowed={f'/{a}/{k}' for a in ('doc', 'index', 'check')
                              for _, k, _, _ in steps}, log=[], hash=sha256(), steps=steps)
        with lock:
            check(grant not in clients, 'grant')
            clients[grant] = entry
        origin = entry['origin'] = CLOCK()
        finish = 0
        try:
            for i, (kind, key, delay, _) in enumerate(steps):
                method = int(kind in ('confirm', 'stale'))
                headers = {'X-Grant': grant}
                if method:
                    headers['X-Version'] = str(27+key-int(kind == 'stale'))
                url = '/%s/%d' % ('check' if method else kind, key)
                if i and kind == 'doc' and steps[i-1][0] == 'index':
                    check(body.decode('ascii') == url, 'pointer')
                    url = body.decode('ascii')
                deadline = origin + finish + delay*NS
                while (left := deadline-CLOCK()) > 0:
                    time.sleep(left / 1e9)
                start = CLOCK()-origin
                client.request(('GET', 'POST')[method], url, headers=headers)
                with client.getresponse() as response:
                    body = response.read()
                    finish = CLOCK()-origin
                    status = response.status
                record(digest, i, method, status, body)
                calls.append(dict(start=start,finish=finish,method=method,status=status,
                                  slot=0,extra=(i == len(steps)-2)))
        finally:
            client.close()
            with lock:
                del clients[grant]
        return dict(block=block, group=name, calls=calls, server=entry['log'],
                    server_sha256=entry['hash'].hexdigest(), client_sha256=digest.hexdigest())

    with Local(('127.0.0.1', 0), Handler) as server:
        loop = threading.Thread(target=server.serve_forever, args=(.03,))
        loop.start()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = list(pool.map(perform, jobs(seed)))
        finally:
            server.shutdown()
            loop.join()
    check(not clients, 'all closed')
    return rows


def verify(doc):
    check(doc['pins'] == pins() and doc['clock'] == 'perf_counter_ns', 'pins')
    groups = Counter()
    statuses = Counter()
    for (block, name, steps), row in zip(jobs(doc['seed']), doc['rows'], strict=True):
        check((row['block'],row['group']) == (block,name), 'order')
        calls = row['calls']
        groups[name] += 1
        expected, prev = sha256(), 0
        for i, (step, call, server) in enumerate(zip(steps, calls, row['server'], strict=True)):
            kind, k, delay, _ = step
            recv, prepared, method, status = server
            check(call['method'] == method == int(kind in ('stale','confirm')), 'method')
            check(call['status'] == status == (409 if kind=='stale' else 200), 'status')
            check(call['slot'] == 0 and call['extra'] is (i == len(calls)-2), 'mask')
            check(call['start'] >= prev+delay*NS and
                  call['start'] < recv <= prepared < call['finish'], 'clock')
            prev = call['finish']
            if kind == 'doc':
                body = bytes(range(256))*4
                body = body[7*k:7*k+256+31*k]
            elif kind == 'index':
                body = b'/doc/%d' % k
            else:
                body = b'%d' % (k+27)
            expected.update(struct.pack('<IBHI', i, method, status, len(body)) + body)
            statuses[str(status)] += 1
        check(expected.hexdigest() == row['server_sha256'] == row['client_sha256'], 'content')
        check(steps[-1][0] == 'doc' and calls[-1]['method'] == 0 and
              calls[-1]['status'] == 200 and not calls[-1]['extra'], 'target')
    check(groups == Counter({k:18 for k in GROUPS}) and statuses['409'] == 36, 'coverage')
    return dict(targets=sum(groups.values()),groups=dict(groups),statuses=dict(statuses))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--collect']), 'arguments')
    if sys.argv[1:]:
        check(not DEST.exists(), 'keep existing capture')
        seed = secrets.randbits(48)
        data = dict(seed=seed, pins=pins(), clock='perf_counter_ns', rows=collect(seed))
        data['summary'] = verify(data)
        with DEST.open('xb') as f:
            f.write((json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode('ascii'))
    raw = DEST.read_bytes().replace(b'\r\n', b'\n')
    doc = json.loads(raw)
    check(doc['summary'] == verify(doc), 'summary')
    print(doc['summary']['targets'], sha256(raw).hexdigest())
