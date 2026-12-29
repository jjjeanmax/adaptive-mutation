"""Local read-only policy checks. No external files, credentials, or network in the service."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import sys
import time

HERE = Path(__file__).resolve().parent
DEST = HERE / 'routine313b.json'
MS = 1_000_000
CLOCK = time.perf_counter_ns


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(payload):
    return sha256(payload).hexdigest()


def pins():
    return {f:digest((HERE/f).read_bytes().replace(b'\r\n',b'\n'))
            for f in ('PLAN313B.md','CONTROL313B.md','routine313b.py')}


def jobs():
    for pair in range(32):
        for blocked in (bool(pair%2),not pair%2):
            yield dict(pair=pair,group='deny_2' if blocked else 'deny_0',
                       gaps=[(65,85,105)[(pair+k)%3] for k in range(3)],
                       pause_ms=720+25*(pair%8), short_ms=3+2*(pair//8))


def wait(until):
    while True:
        remain = until-CLOCK()
        if remain<=0:
            return
        time.sleep(remain / 1e9)


def measure(job):
    pair = job['pair']
    store = [bytearray((pair*17+k*13+z*43)&255 for k in range(4096))
             for z in range(3)] + [bytearray(b'0')]
    ordinary, owner = 0,1
    permissions = [{ordinary,owner} for _ in store]
    if job['group']=='deny_2':
        for item in (1,2):
            permissions[item].remove(ordinary)
    hits = [0]*len(store)

    def serve(role, key):
        if role not in permissions[key]:
            return 403,b''
        hits[key] += 1
        return 200,BytesIO(store[key]).read()

    calls, proofs = [], []
    origin = CLOCK()

    def get(key, pause, extra=False):
        wait(origin+(calls[-1]['finish'] if calls else 0)+pause*MS)
        start = CLOCK()-origin
        status,body = serve(ordinary,key)
        finish = CLOCK()-origin
        calls.append(dict(start=start,finish=finish,method=0,status=status,slot=0,extra=extra))
        proofs.append(digest(body))
        return body

    before = get(0,300)
    for k,gap in zip((1,2,0),job['gaps'],strict=True):
        get(k,gap)
    pointer = get(3,job['pause_ms'],extra=True)
    after = get(int(pointer),job['short_ms'])
    check(before==after==bytes(store[0]),'same resource')
    return dict(job,calls=calls,reply_sha256=proofs,read_counts=hits)


def verify(doc):
    check(doc['pins']==pins(),'code or plan changed')
    group_sizes, pairs = Counter(), {}
    long, short, spans, ages = [], [], [], []
    for job,row in zip(jobs(),doc['rows'],strict=True):
        check(all(job[k]==row[k] for k in job),'schedule')
        pair = job['pair']
        group_sizes[row['group']] += 1
        blocked = row['group']=='deny_2'
        expected = [bytes((pair*17+z*43+i*13)%256 for i in range(4096)) for z in (0,1,2)]
        one,two = (b'',b'') if blocked else expected[1:]
        bodies = [expected[0],one,two,expected[0],b'0',expected[0]]
        check([digest(v) for v in bodies]==row['reply_sha256'],'content')
        check(row['read_counts']==[3,int(not blocked),int(not blocked),1],'policy')
        check(pairs.setdefault(pair,row['reply_sha256'][-1])==row['reply_sha256'][-1],'pair')
        calls = row['calls']
        delays = [300,*job['gaps'],job['pause_ms'],job['short_ms']]
        prev = 0
        for i,(r,delay) in enumerate(zip(calls,delays,strict=True)):
            check(r['slot']==0 and r['method']==0 and r['extra'] is (i==4),'method')
            check(r['status']==(403 if blocked and i in (1,2) else 200),'status')
            start,finish = r['start'],r['finish']
            check(type(start) is int and type(finish) is int and start<finish,'clock')
            gap = start-prev
            check(gap>=delay*MS,'pause')
            prev = finish
            spans.append(finish-start)
            if i==4:
                long.append(gap)
            if i==5:
                short.append(gap)
        if blocked:
            ages.append(calls[-1]['start']-calls[1]['start'])
    check(len(pairs)==32 and group_sizes=={'deny_0':32,'deny_2':32},'groups')
    print('groups',sorted(group_sizes.items()),'calls',len(spans))
    for label,v in (('pause',long),('after extra',short),('call',spans),('first refusal age',ages)):
        print(label,len(v),min(v)/MS,max(v)/MS,'ms')
    print('both refusals in 2 s',sum(age<=2000*MS for age in ages))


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
