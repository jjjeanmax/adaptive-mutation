"""Passive replay of a pinned public correction study, no client answers in the estimator."""
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys

from capture265r import HERE, a, check, verify_or_write
from phase_request_document_version import Delivery,observe

PINS = {
    "correction-s1.state.json": "8b2df6998c103ebf32e7e4a481c20507b43b2d82",
    "correction-s2.state.json": "73d42c8bd8c2c37b7908e0200cc7a676caaa6416",
    "correction-s3.state.json": "5e2e382eccb91e39eb17016996ca0e6c7e0efba1",
    "correction-b1.state.json": "671ad0cade73913f1809d5dc7e55f0729055f44e",
    "correction-b2.state.json": "c561514a7ce0a370c6f5ba14fb1304dea3842236",
    "correction-b3.state.json": "151b46258912e3387e4b028a03b608287cdebd9e",
    "probe.jsonl": "9fbde2c64895e56f1ed0cd537ee7300c432d6082",
    "probe-vps.jsonl": "a4a7a369bedf219c918bb74ca3bf4955a4b36a01",
    "page-codes.csv": "dfea438e1161fc5132b71b28be1f7a41df09ca1d"
}
DEST = HERE/'versions266.json'
SOURCE = 'sands-lab/aisearch-data@73e1e0541c9e18e7a38f611f594671c97e86e930'
MS = 1_000_000


def ns(x):
    check(type(x) in (int,Decimal))
    return int(Decimal(x)*1_000_000_000)


def records(path,name):
    raw = (path/name).read_bytes()
    check(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==PINS[name])
    return raw


def pages(path):
    for group in ('s1','s2','s3','b1','b2','b3'):
        source = json.loads(records(path,f'correction-{group}.state.json'),parse_float=Decimal)
        origin = 'origin-'+('a' if group.startswith('s') else 'b')
        check(source['host']==origin+'.example' and len(source['pages'])==54)
        for p in source['pages']:
            check(source['run_id'] in p['page_id'] and p['url']=='https://'+source['host']+p['path'])
            check(p['path']=='/correction/'+p['format']+'/'+p['page_id']+'/2048')
            check(len(p['reasks'])==1 and p['status'] in ('void','done'))
            if p['status']=='void':
                check(p['reasks'][0]['status']=='pending')
                continue
            check(p['warm']['status']==p['reasks'][0]['status']=='done')
            check('depth=50%' in p['reasks'][0]['question'])
            yield group,origin,p


def histories(path):
    by_page = defaultdict(list)
    for name,origin in (('probe.jsonl','a'),('probe-vps.jsonl','b')):
        for line in records(path,name).splitlines():
            item = json.loads(line,parse_float=Decimal)
            if '/correction/' not in item['url']:
                continue
            url = item['url']
            check(url==f"https://origin-{origin}.example"+item['page_key'])
            by_page[url].append(Delivery(url,ns(item['ts_unix']),item['method'],
                                        item['status_code'],item['bytes_sent'],item['etag_sent']))
    return by_page


def windows(p):
    warm,second = p['warm'],p['reasks'][0]
    t0,t1 = ns(warm['sent_unix']),ns(warm['done_unix'])
    start,stop = ns(second['sent_unix']),ns(second['done_unix'])
    switch = ns(p['flip_unix'])
    check(0<=t0<t1<switch<start<stop)
    return t0,t1,switch,start,stop


def sample(p,items):
    t0,t1,switch,start,stop = windows(p)
    limits = {'early':(start,min(start+250*MS,stop)),'full':(start,stop),
              'margin':(start+1000*MS,stop-1000*MS)}
    old,new = p['etag_a'],p['etag_b']
    check(all(v.version in (old,new) for v in items))
    output = {}
    for key,(begin,end) in limits.items():
        # A collapsed interval contributes uncertainty, never a full-window fallback.
        if end<=begin:
            output[key] = None
        else:
            output[key] = observe(p['url'],old,new,t0,t1,switch,begin,end,items)
    return output


def identity(p):
    return hashlib.sha256(p['url'].encode()).hexdigest()


def pins():
    return {f.name:a.c.digest(f) for f in (Path(__file__),HERE/'PLAN266.md',
             a.LAB/'phase_request_document_version.py')}


def capture(path):
    by_page = histories(path)
    out = {}
    groups = Counter()
    for group,origin,page in pages(path):
        token = identity(page)
        check(token not in out)
        items = tuple(by_page.pop(page['url'],()))
        out[token] = sample(page,items)
        groups[group] += 1
    check(len(out)==320)
    return dict(pins=pins(),groups=groups,source=SOURCE,records=out,
                receipt_clock=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
