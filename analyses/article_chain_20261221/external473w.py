"""WPT 473W: offline aggregate checks, optional read-only HTTPS replication.

No projects, archives, local configuration or credentials are loaded.
Test bodies and code are never fetched. Only timestamps, object metadata
and bounded JSON test reports are used. Nothing is written to disk.
"""
from argparse import ArgumentParser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from gzip import GzipFile
from hashlib import sha256
from io import BytesIO
import json
import re
from time import sleep
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler


RUNS = ('https://wpt.fyi/api/runs?from=2026-12-19T00:00:00Z'
        '&to=2026-12-20T00:00:00Z&max-count=500')
GCS = 'https://storage.googleapis.com/storage/v1/b/wptd-results/o?'
BASE = 'https://storage.googleapis.com/wptd-results/'
IDS = '852be6e05e11f0ff68546581ba9c9927b6f8d8d36790f58a37fb4572da3359d4'
LIMIT = 300_000
DEADLINE = 250_000  # microseconds
US = 1_000_000


def check(ok, label):
    if not ok:
        raise ValueError(label)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(url, generation=None):
    cap = 8_000_000
    for attempt in range(3):
        try:
            with build_opener(NoRedirect).open(url, timeout=16) as r:
                if generation is not None:
                    check(r.headers.get('x-goog-generation') == generation, 'object generation')
                data = r.read(cap+1)
            break
        except (URLError, TimeoutError, ConnectionError):
            if attempt == 2:
                raise
            sleep(attempt+1)
    check(len(data)<=cap, 'wire size')
    if data.startswith(b'\x1f\x8b'):
        with GzipFile(fileobj=BytesIO(data)) as g:
            data = g.read(cap+1)
    check(len(data)<=cap, 'unpacked size')
    return json.loads(data)


def objects(revision):
    check(re.fullmatch('[a-f0-9]{40}',revision), 'revision')
    result = get(GCS+urlencode({'prefix':revision+'/',
                  'fields':'nextPageToken,items(name,generation,size,timeCreated)',
                  'maxResults':500}))
    check('nextPageToken' not in result, 'incomplete storage listing')
    return result.get('items',[])


def us(s):
    check(s.endswith('Z'), 'UTC')
    delta = datetime.fromisoformat(s[:-1]+'+00:00')-datetime(1970,1,1,tzinfo=timezone.utc)
    return (86400*delta.days+delta.seconds)*US+delta.microseconds


def report(pair):
    run,obj = pair
    data = get(run['raw_results_url'],obj['generation'])
    for k in ('time_start','time_end'):
        check(type(data[k]) is int and data[k]*1000 == us(run[k]),k)
    rows = data['results']
    check(type(rows) is list,'test results')
    tests, children = Counter(), Counter()
    hidden = 0
    for row in rows:
        tests[row['status']] += 1
        sub = Counter(t['status'] for t in (row.get('subtests') or []))
        children.update(sub)
        hidden += int(row['status']=='OK' and sub['FAIL']>0)
    return [run['id'],tests,children,hidden]


def stats(values):
    a=sorted(values)
    n=len(a)
    return [n,a[0],a[(n-1)//2],a[n//2],a[-1],sum(x<0 for x in a),sum(0<=x<DEADLINE for x in a)]


def fingerprint(rows):
    return sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def online():
    runs=sorted(get(RUNS),key=lambda x:x['id'])
    ids=sorted(str(x['id']) for x in runs)
    check(sha256(','.join(ids).encode()).hexdigest()==IDS,'population changed')
    revs=sorted({x['full_revision_hash'] for x in runs})
    with ThreadPoolExecutor(4) as pool:
        catalog={m['name']:m for group in pool.map(objects,revs) for m in group}
        chosen=[]
        stamps=[]
        for x in runs:
            url=x['raw_results_url']
            check(url.startswith(BASE) and x['time_start'].startswith('2026-12-19T'),'day')
            name=url[len(BASE):]
            check(re.fullmatch(x['full_revision_hash']+r'/[a-zA-Z0-9_.-]+/report\.json',name),'object')
            m=catalog[name]
            start,end,created=map(us,(x['time_start'],x['time_end'],x['created_at']))
            check(start < end,'nonpositive interval')
            stamps.append([x['id'],name,m['generation'],int(m['size']),start,end,us(m['timeCreated']),created])
            if int(m['size'])<=LIMIT:
                chosen.append((x,m))
        check(len({x[1] for x in stamps})==len(stamps),'repeated object')
        check(sum(int(m['size']) for _,m in chosen)<=1_000_000,'download budget')
        details=list(pool.map(report,chosen))
    complete={key for key,tests,_,_ in details if tests}
    tests,children=Counter(),Counter()
    for _,a,b,_ in details:
        tests.update(a)
        children.update(b)
    gaps=[z[6]-z[5] for z in stamps]
    api=[z[7]-z[5] for z in stamps]
    negative=Counter(x['browser_name'] for x,g in zip(runs,gaps) if g<0)
    check(all((g<0)==(a<0) for g,a in zip(gaps,api)), 'signs')
    return dict(negative=negative,min_nonnegative=[min(g for g in v if g>=0) for v in (gaps,api)],
                browsers=Counter(x['browser_name'] for x in runs),revisions=len(revs),
                storage=stats(gaps),
                register=stats(api),
                after_object=stats([x[7]-x[6] for x in stamps]),
                with_tests=stats([x[6]-x[5] for x in stamps if x[0] in complete]),
                object_bytes=sum(x[3] for x in stamps),sample=len(chosen),
                sample_bytes=sum(int(m['size']) for _,m in chosen),
                blank=sum(not a for _,a,_,_ in details),tests=tests,subtests=children,
                reports_failed=sum(bool(b['FAIL']) for _,_,b,_ in details),
                ok_with_fail=sum(v for _,_,_,v in details),
                reports_ok_fail=sum(v>0 for _,_,_,v in details),
                evidence=fingerprint(stamps),results=fingerprint(details))

# Each timestamp summary contains n, minimum, two middle order statistics,
# maximum, negative count and count in [0,250 ms). All times in microseconds.
EXPECTED = dict(
    browsers={'safari':86,'chrome':75,'firefox':72,'edge':5}, revisions=44,
    negative={'safari':28}, min_nonnegative=[5_097_000,9_625_875],
    storage=[238,-28_115_000,226_785_000,227_430_000,3_186_205_000,28,0],
    register=[238,-21_650_218,251_043_234,251_289_015,3_509_745_023,28,0],
    after_object=[238,2_472_380,3_649_051,3_652_626,622_063_516,0,0],
    with_tests=[151,-28_115_000,228_170_000,228_170_000,3_186_205_000,21,0],
    object_bytes=245_675_283,sample=225,sample_bytes=982_169,blank=74,
    tests={'SKIP':8,'OK':1149,'FAIL':197,'PASS':220,'ERROR':35,'CRASH':4,'TIMEOUT':6},
    subtests={'PASS':110559,'FAIL':13305,'PRECONDITION_FAILED':64,'NOTRUN':8,'TIMEOUT':2},
    reports_failed=63,ok_with_fail=589,reports_ok_fail=61,
    evidence='348fb8d58ba8ac4bebfc012491435fdeb2e83f3140f69204e1544e40ecbd827b',
    results='c8ca24f90b46df4d97393a036ee8857fa03f2efb41721e4dc5566a4b193e2f39')


FINGERPRINT='29c192f93e081939e1c8238c3496d38decc5acea992b50e783656d52adfb45bd'


def verify(d):
    n=sum(d['browsers'].values())
    check(n==238 and n-d['sample']==13 and d['revisions']==44,'cohort')
    check(d['object_bytes']-d['sample_bytes']==244_693_114,'size')
    check(d['sample']-d['blank']==d['with_tests'][0]==151,'nonempty')
    for key in ('storage','register','after_object','with_tests'):
        count,minimum,left,right,maximum,negative,in_window=d[key]
        check(minimum<=left<=right<=maximum and 0<=negative+in_window<=count,'order')
        check(count==n or key=='with_tests','size')
        check((minimum<0)==(negative>0) and in_window==0,'timestamp signs')
    check(sum(d['negative'].values())==d['storage'][5]==d['register'][5]==28,'negative')
    check(n-d['storage'][5]==210 and min(d['min_nonnegative'])>DEADLINE,'positive')
    # Conditional sensitivity only. No synchronization bound was measured.
    check(d['after_object'][1]-DEADLINE==2_222_380,'offset required')
    check(sum(d['tests'].values())==1619 and sum(d['subtests'].values())==123938,'outcomes')
    check(d['reports_ok_fail']<=d['reports_failed']<=d['with_tests'][0] and
          d['reports_ok_fail']<=d['ok_with_fail']<=min(d['tests']['OK'],d['subtests']['FAIL']),'nested')
    check(fingerprint(d)==FINGERPRINT,'evidence or aggregates differ')


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--verify',required=True,action='store_true',help='check aggregate arithmetic')
    parser.add_argument('--online',action='store_true',help='also read the pinned public WPT cohort into RAM')
    args=parser.parse_args()
    verify(EXPECTED)
    if args.online:
        current=online()
        verify(current)
        check(current==EXPECTED,'source drift')
    print('473W:', 'public reports and metadata' if args.online else 'saved aggregates only')
    print('238 runs. Report creation minus stated end: 28 negative, 0 in [0,250 ms), 210 later.')
    print('225 bounded reports, 151 nonempty. 589 of 1149 OK entries contain FAIL in 61 reports.')
    print('No proven clock offset bound or task-level incident labels.')


if __name__ == '__main__':
    main()
