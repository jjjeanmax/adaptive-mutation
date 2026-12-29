"""Local q0 controls for 313. No network, classifiers or private data."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import sys
import time

HERE = Path(__file__).resolve().parent
DEST = HERE / 'routine313.json'
MS = 1_000_000
CLOCK = time.perf_counter_ns
WIDTH = 4096
GROUPS = [(m,c,n) for m in (0,1) for c in (False,True) for n in (1,2)]


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(payload):
    return sha256(payload).hexdigest()


def pins():
    return {f:digest((HERE/f).read_bytes().replace(b'\r\n',b'\n'))
            for f in ('PLAN313.md','CONTROL313.md','routine313.py')}


def jobs():
    for block in range(32):
        for j in range(8):
            m, conflict, n = GROUPS[(block+j)%8]
            name = ('GET','POST')[m] + ('_409_' if conflict else '_200_') + str(n)
            yield dict(block=block, group=name, method=m, conflict=conflict, extra_count=n,
                       gaps=[(65,85,105)[(block+k)%3] for k in range(3)],
                       pause_ms=720+25*(block%8),
                       short_ms=[(3,5,7,9)[(block+block//8+k)%4] for k in range(n)])


def wait(deadline):
    while True:
        remain = deadline-CLOCK()
        if remain<=0:
            return
        time.sleep(remain / 1e9)


def measure(job):
    # Every invocation owns a different memory store and starts a fresh clock.
    block = job['block']
    def material(version):
        return bytearray((block*17 + version*71 + k*11 + k//37) & 255 for k in range(WIDTH))
    files = {'index':bytearray(b'catalog'), 'catalog':bytearray(b'1'), 'item':material(1)}
    proofs, calls = [], []
    origin = CLOCK()

    def request(method, key, version=None, value=None, *, extra=False):
        start = CLOCK()-origin
        status = 200
        if key=='item' and version != bytes(files['catalog']):
            status, response = 409,b''
        elif method==0:
            response = BytesIO(files[key]).read()
        else:
            check(key=='item' and value==digest(files[key]),'bad submitted digest')
            files['confirmation'] = bytearray(value.encode('ascii'))
            response = BytesIO(files['confirmation']).read()
        finish = CLOCK()-origin
        calls.append(dict(start=start,finish=finish,method=method,status=status,
                          slot=0,extra=extra))
        proofs.append(digest(response))
        return response

    def pause(ms):
        wait(origin+calls[-1]['finish']+ms*MS)

    wait(origin+300*MS)
    old = request(0,'catalog')
    for gap in job['gaps'][:2]:
        pause(gap)
        read = request(0,'item',old)
        check(read==material(1),'initial read')
    if job['conflict']:
        files.update(catalog=bytearray(b'2'),item=material(2))
    pause(job['gaps'][2])
    request(job['method'],'item',old,digest(read))
    check(('confirmation' in files)==bool(job['method'] and not job['conflict']),
          'unexpected confirmation')
    pause(job['pause_ms'])
    where = 'catalog'
    if job['extra_count']==2:
        where = request(0,'index',extra=True).decode('ascii')
        pause(job['short_ms'][0])
    current = request(0,where,extra=True)
    pause(job['short_ms'][-1])
    final = request(0,'item',current)
    check(final==material(1+int(job['conflict'])),'target content')
    return dict(job,calls=calls,reply_sha256=proofs)


def verify(doc):
    check(doc['pins']==pins(),'code or plan changed')
    group_sizes, warm, long, short, spans = Counter(), [], [], [], []
    for job,row in zip(jobs(),doc['rows'],strict=True):
        check(all(job[k]==row[k] for k in job),'schedule')
        group_sizes[row['group']] += 1
        method = job['method']
        conflict = job['conflict']
        n = job['extra_count']
        # Reconstruct delivered content independently of the in-memory service.
        def reference(version):
            return bytes((17*job['block'] + 71*version + 11*i + divmod(i,37)[0])%256
                         for i in range(WIDTH))
        before = reference(1)
        posted = digest(before).encode('ascii')
        fourth = b'' if conflict else posted if method else before
        expected = [b'1',before,before,fourth]
        if n==2:
            expected.append(b'catalog')
        expected.extend([b'2' if conflict else b'1',reference(2 if conflict else 1)])
        check(list(map(digest,expected))==row['reply_sha256'],'response fingerprint')
        calls = row['calls']
        check(len(calls)==len(expected)==5+n,'calls')
        delays = [300,*job['gaps'],job['pause_ms'],*job['short_ms']]
        prev = 0
        for i,(r,delay) in enumerate(zip(calls,delays,strict=True)):
            check(r['slot']==0 and r['method']==(method if i==3 else 0),'method')
            check(r['extra'] is (4<=i<4+n),'extra')
            check(r['status']==(409 if i==3 and conflict else 200),'status')
            start,finish = r['start'],r['finish']
            check(type(start) is int and type(finish) is int and start<finish,'clock')
            gap = start-prev
            check(gap>=delay*MS,'pause')
            prev = finish
            spans.append(finish-start)
            if i==0:
                warm.append(gap)
            elif i==4:
                long.append(gap)
            elif i>=5:
                short.append(gap)
    check(len(group_sizes)==8 and set(group_sizes.values())=={32},'groups')
    print('groups',sorted(group_sizes.items()),'calls',len(spans))
    for label,v in (('warmup',warm),('pause',long),('after extra',short),('call',spans)):
        print(label,len(v),min(v)/MS,max(v)/MS,'ms')


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect']),'arguments')
    if sys.argv[1:]:
        check(not DEST.exists() and sys.platform=='win32','new Windows run only')
        signature = pins()
        with ThreadPoolExecutor(max_workers=16) as pool:
            rows = list(pool.map(measure,jobs()))
        doc = dict(pins=signature, clock='perf_counter_ns',platform=sys.platform,rows=rows)
        verify(doc)
        with DEST.open('xb') as f:
            f.write((json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode('ascii'))
    verify(json.loads(DEST.read_bytes()))
    print(digest(DEST.read_bytes()))
