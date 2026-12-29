"""Ubuntu public text metadata only. Python 3.12. Cache stays outside Git."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import sys
import time
from tempfile import NamedTemporaryFile
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
BASE = "https://api.launchpad.net/1.0/ubuntu/"
ROOT = BASE + '+archive/primary'
LIST = 'https://lists.ubuntu.com/archives/noble-changes/2024-'
ARCHES = ('amd64','arm64','armhf','ppc64el','riscv64','s390x')
UTC = timezone.utc


def require(cond, detail='metadata invariant'):
    if not cond:
        raise ValueError(detail)


def digest(x):
    return sha256(x).hexdigest()


def write(name, obj):
    (HERE/name).write_text(json.dumps(obj,ensure_ascii=False,indent=1,sort_keys=True)+'\n',
                           encoding='utf8',newline='\n')


def iso(ts):
    return datetime.fromisoformat(ts).astimezone(UTC)


def fetch(cache, url):
    loc = urlsplit(url)
    require(loc.scheme=='https' and (url.startswith(ROOT) or url.startswith(LIST) or
            re.fullmatch(re.escape(BASE)+r'\+source/[\w.+~-]+/[^/]+/\+build/\d+',url) or
            (loc.hostname=='launchpad.net' and loc.path.startswith('/ubuntu/+source/')
             and loc.path.endswith(('.buildinfo','_BUILDING.txt.gz')))))
    file = cache / digest(url.encode())
    if not file.exists():
        for attempt in range(3):
            try:
                with urlopen(url,timeout=32) as resp:
                    final = urlsplit(resp.geturl())
                    require(final.scheme=='https' and final.hostname in
                            {loc.hostname,'launchpadlibrarian.net'})
                    data = resp.read(12000001)
                require(0<len(data)<=12000000, 'size')
                # A second reader of this URL must never see a partial response.
                with NamedTemporaryFile(dir=cache, delete=False) as out:
                    tmp = Path(out.name)
                    out.write(data)
                try:
                    tmp.replace(file)
                finally:
                    tmp.unlink(missing_ok=True)
                break
            except OSError:
                if attempt==2:
                    raise
                time.sleep(2**attempt)
    return file.read_bytes()


def unpack(data,limit=40000000):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(limit+1)
    require(len(raw)<=limit, 'decompressed size')
    return raw.decode('utf8','replace')


def entries(cache, url):
    obj = json.loads(fetch(cache,url))
    require(obj['total_size']==len(obj['entries']) and not obj.get('next_collection_link'))
    return obj['entries']


def journal(cache, month):
    path = cache / (month+'.txt')
    if not path.exists():
        path.write_text(unpack(fetch(cache,LIST+month+'.txt.gz'),95000000),encoding='utf8')
    path2 = cache / (month+'.idx')
    if not path2.exists():
        path2.write_text(fetch(cache,LIST+month+'/date.html').decode('utf8','replace'),encoding='utf8')
    index = {(k,v):n for n,k,v in re.findall(
        r'<A HREF="(\d+)\.html"[^>]*>\[ubuntu/noble-proposed\] ([^ ]+) ([^ ]+) \(Accepted\)',
        path2.read_text('utf8'),re.I)}
    out = []
    for msg in path.read_text('utf8').split('\nFrom '):
        if 'Subject: [ubuntu/noble-proposed]' not in msg or '\nArchitecture: source\n' not in msg:
            continue
        def field(name):
            return re.search('^'+name+r': (.+)$',msg,re.M)[1]
        name,version = field('Source'),field('Version')
        date = parsedate_to_datetime(field('Date')).replace(tzinfo=UTC).isoformat()
        text = msg.split('-------------- next part')[0]
        if 'No-change rebuild for CVE-2024-3094' in text:
            label = 'xz'
        elif 'No-change rebuild for libevent t64' in text:
            label = 'event'
        elif name=='fuse-zip' and 'libzip4t64' in text:
            label = 'zip'
        else:
            continue
        out.append((date,name,version,label,month,index.get((name,version))))
    return sorted(out)


def selected(cache):
    april = [r for r in journal(cache,'April') if r[0].startswith('2024-04-01')]
    group = [r for r in april if r[3]=='event']
    xz = [r for r in april if r[3]=='xz']
    pre = [r for r in xz if r[0]<group[0][0]][-8:]
    post = [r for r in xz if r[0]>group[-1][0]][:8]
    more = [r for r in xz if r[1]=='suricata']
    primary = pre+group+post+more
    dev = [r for r in journal(cache,'March') if r[1]=='fuse-zip']
    require(len(group)==17 and len(set(primary))==34 and len(dev)==2)
    require(all(r[5] for r in primary+dev))
    return primary+dev


def packages(cache, name):
    return entries(cache, ROOT+'?'+urlencode(dict(ws_op='getPublishedSources',
        source_name=name,exact_match='true',distro_series=BASE+'noble')).replace('ws_op','ws.op'))


def publications(cache, arch):
    url = ROOT+'?ws.op=getPublishedBinaries&'+urlencode(dict(binary_name='liblzma5',
        exact_match='true',distro_arch_series=BASE+'noble/'+arch))
    rows = entries(cache,url)
    out = []
    for row in rows:
        require(row['binary_package_name']=='liblzma5' and
                row['distro_arch_series_link']==BASE+'noble/'+arch)
        if row['pocket'] not in ('Proposed','Release') or not row['date_published']:
            continue
        if row['date_published']<'2024-04-10':
            out.append((row['date_published'],row['binary_package_version'],
                        row['pocket'],int(row['self_link'].split('/')[-1])))
    return sorted(out)


def jobs(cache, record):
    url = record['self_link']
    require(url.startswith(ROOT+'/+sourcepub/'))
    return entries(cache,url+'?ws.op=getBuilds')


def match(job, name, ver, arch):
    return (job['source_package_name']==name and job['source_package_version']==ver
            and job['arch_tag']==arch and job['distro_series_link']==BASE+'noble'
            and job['pocket']=='Proposed' and job['archive_link']==ROOT)


def history(cache, row):
    cutoff,name,version,_,_,_ = row
    if name=='fuse-zip':
        return None
    records = sorted((p for p in packages(cache,name) if p['pocket']=='Proposed'
                      and p['source_package_version']!=version and p['date_published']
                      and iso(p['date_published']) < iso(cutoff)),
                     key=lambda p:p['date_published'],reverse=True)
    for rec in records:
        prior = rec['source_package_version']
        runs = [r for r in jobs(cache,rec) if match(r,name,prior,'amd64') and r['datebuilt']
                and iso(r['datebuilt'])<iso(cutoff) and r['buildstate']=='Successfully built']
        if not runs:
            continue
        require(len(runs)==1)
        run = runs[0]
        url = run['buildinfo_url']
        data = fetch(cache,url) if url else None
        return run,rec,data
    return None


def current(cache, row):
    cutoff,name,v,*_ = row
    records = [p for p in packages(cache,name) if p['pocket']=='Proposed' and
               p['source_package_version']==v]
    require(len(records)==1, (name,v,len(records)))
    runs = jobs(cache,records[0])
    return records[0],runs


def release(cache,row):
    cutoff,name,version,_,_,_ = row
    records = entries(cache,ROOT+'?ws.op=getPublishedBinaries&'+urlencode(
        dict(binary_name=name,exact_match='true',distro_arch_series=BASE+'noble/amd64')))
    choices = [p for p in records if p['pocket']=='Release'
               and p['binary_package_name']==p['source_package_name']==name
               and p['distro_arch_series_link']==BASE+'noble/amd64'
               and p['source_package_version']!=version and p['date_published']
               and iso(p['date_published']) < iso(cutoff)]
    if not choices:
        return None
    latest = max(p['date_published'] for p in choices)
    rec, = [p for p in choices if p['date_published']==latest]
    if not rec.get('build_link'):
        return None
    run = json.loads(fetch(cache,rec['build_link']))
    require(run['self_link']==rec['build_link'] and run['arch_tag']=='amd64'
        and run['source_package_version']==rec['source_package_version']
        and run['source_package_name']==name and run['archive_link']==ROOT
        and run['buildstate']=='Successfully built' and iso(run['datebuilt'])<iso(cutoff))
    data = fetch(cache,run['buildinfo_url']) if run['buildinfo_url'] else None
    return run,rec,data


def collect(cache):
    cache.mkdir(exist_ok=True,parents=True)
    rows = selected(cache)
    print('Selection',len(rows),flush=True)
    def one(row):
        try:
            prev = history(cache,row)
            if prev is None and row[1]!='fuse-zip':
                prev = release(cache,row)
            current(cache,row)
            return ('prior' if prev else 'none')
        except Exception as exc:
            print(row[1:3],type(exc).__name__,str(exc)[:135],flush=True)
            return 'missing'
    from collections import Counter
    with ThreadPoolExecutor(4) as pool:
        print(Counter(pool.map(one,rows)),flush=True)
        print([len(p) for p in pool.map(lambda a:publications(cache,a),ARCHES)])


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
