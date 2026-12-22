"""Fetch only revision metadata in an operator-published list. No editor or text requested."""
from collections import defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import time
from urllib import parse, request
from urllib.error import HTTPError

URL='https://security.wikimedia.org/data/openai-wikimedia-edits-2026-10-04.csv'
SHA='300511bb7b90a7b2a5bfae4c7d80061b16617f16e4242204cb5c264cc32cc9c6'
HERE=Path(__file__).resolve().parent
HEAD={'User-Agent':'Lab02Research/1.0 (academic aggregate data verification)'}
SITES={'en.wikipedia.org','test.wikipedia.org','incubator.wikimedia.org','commons.wikimedia.org',
       'meta.wikimedia.org','test2.wikipedia.org','www.mediawiki.org','simple.wikipedia.org','bg.wikipedia.org'}


def check(condition):
    if not condition:
        raise ValueError('unexpected source or revision metadata')


def read(url):
    with request.urlopen(request.Request(url,headers=HEAD),timeout=15) as r:
        check(r.status==200 and parse.urlparse(r.url).hostname==parse.urlparse(url).hostname)
        return r.read(4_000_000)


def references():
    data=read(URL)
    check(hashlib.sha256(data).hexdigest()==SHA)
    groups=defaultdict(list)
    for row, in csv.reader(io.StringIO(data.decode('utf-8-sig'))):
        uri=parse.urlparse(row)
        check(uri.scheme=='https' and uri.hostname in SITES and uri.path=='/w/index.php')
        p=parse.parse_qs(uri.query)
        check(set(p) in ({'diff','oldid','title'},{'oldid','title'},{'diff'}))
        key=(p.get('oldid') or p.get('diff'))[0]
        check(key.isdecimal() and int(key)>0 and int(key) not in groups[uri.hostname])
        groups[uri.hostname].append(int(key))
    check(set(groups)==SITES and sum(map(len,groups.values()))==54)
    return groups


def query(host,ids):
    time.sleep(6)
    check(host in SITES and 0<len(ids)<=50)
    args=dict(action='query',format='json',formatversion=2,prop='revisions',
              rvprop='ids|timestamp|size',revids='|'.join(map(str,sorted(ids))))
    link='https://'+host+'/w/api.php?'+parse.urlencode(args)
    for attempt in range(3):
        try:
            doc=json.loads(read(link))
            break
        except HTTPError as exc:
            if attempt==2 or exc.code not in (429, 503):
                raise
            pause=exc.headers.get('Retry-After','')
            time.sleep(max(int(pause) if pause.isdecimal() else 0, 65*(attempt+1)))
    check('error' not in doc and 'continue' not in doc and 'query' in doc)
    found={}
    for page in doc['query'].get('pages',[]):
        for r in page.get('revisions',[]):
            key=r['revid']
            check(key in ids and key not in found)
            found[key]=dict(site=host,page=page['pageid'],revision=key,
                            parent=r['parentid'],time=r['timestamp'],size=r.get('size'))
    return found


def collect():
    results=[]
    for host,ids in sorted(references().items()):
        revisions=query(host,ids)
        parents={r['parent'] for r in revisions.values()}-{0}-set(ids)
        previous=query(host,parents) if parents else {}
        print(host,len(ids),len(revisions),len(parents),len(previous),flush=True)
        for key in ids:
            row=revisions.get(key)
            parent=(revisions|previous).get(row['parent']) if row else None
            results.append(dict(site=host,listed=key,current=row,previous=parent))
    return results


if __name__=='__main__':
    rows=collect()
    with (HERE/'records.json').open('x',encoding='utf-8',newline='\n') as f:
        json.dump(rows,f,sort_keys=True,indent=2)
        f.write('\n')
