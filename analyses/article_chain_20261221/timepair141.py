"""Passive two-observer agreement audit on the public Train Ticket archive.

Never extract files or retain payloads. Compare exact trace and span keys.
Durations are recorded clocks, not measurements of collector delivery.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tarfile

from prepare135 import check, digest, save

PIN = '3d77e18192e2ef2fe5623a78e9a847ff619839d8d3859011adc03e2c1e6a76fb'
DOI = '10.5281/zenodo.14885259'


def spans(path,counts):
    with path.open('rb') as f:
        check(hashlib.file_digest(f,'sha256').hexdigest()==PIN)
        f.seek(0)
        with tarfile.open(fileobj=f,mode='r|gz') as arc:
            for file in arc:
                if not file.isfile():
                    continue
                counts['files'] += 1
                for rs in json.loads(arc.extractfile(file).read())['resource_spans']:
                    for scope in rs['scopeSpans']:
                        for s in scope['spans']:
                            if s['kind'] not in (2,3):
                                continue
                            kind = 'client' if s['kind']==3 else 'server'
                            counts[kind] += 1
                            h = {a['key']:a['value'] for a in s['attributes']
                                 if a['key'] in ('http.method','http.status_code')}
                            if len(h)!=2:
                                continue
                            counts[kind+'_http'] += 1
                            parent = s.get('parent_span_id')
                            if not parent:
                                counts[kind+'_root'] += 1
                                if kind=='server':
                                    continue
                            trace = s['trace_id']
                            sid = s['span_id'] if kind=='client' else parent
                            check(len(trace)==32 and len(sid)==16)
                            # Concatenation is injective for these verified fixed lengths.
                            key = bytes.fromhex(trace+sid)
                            check(len(key)==24)
                            row = (sys.intern(h['http.method']['string_value']),
                                   int(h['http.status_code']['int_value']),
                                   int(s['start_time_unix_nano']),int(s['end_time_unix_nano']))
                            yield kind,key,row


def audit(c,client,server):
    m,x,a,d = client
    n,y,b,h = server
    c['pairs'] += 1
    c['same_method'] += int(m==n)
    c['same_code'] += int(x==y)
    c['both_success'] += int(200<=x<300 and 200<=y<300)
    c['both_non_success'] += int(not 200<=x<300 and not 200<=y<300)
    c['classes_disagree'] += int((200<=x<300)!=(200<=y<300))
    c['valid_http_codes'] += int(100<=x<=599 and 100<=y<=599)
    for k,i,j in (('client',a,d),('server',b,h)):
        c[k+'_zero'] += int(i==j)
        c[k+'_negative'] += int(i>j)
        c[k+'_whole_ms'] += int(i%1_000_000==j%1_000_000==0)
        c[k+'_whole_us'] += int(i%1000==j%1000==0)
    c['strict_inside'] += int(a<b<h<d)
    c['inside'] += int(a<=b<h<=d)
    c['weak_inside'] += int(a<=b<=h<=d)
    c['zero_inside'] += int(a<=b==h<=d)
    c['starts_before'] += int(b<a)
    c['ends_later'] += int(h>d)
    c['both_overruns'] += int(b<a and h>d)
    c['same_end'] += int(h==d)
    c['server_end_before_client_end'] += int(h<d)
    c['nonoverlap'] += int(h<a or b>d)
    c['inside_with_earlier_end'] += int(a<=b<h<d)
    for interval in (0,100_000,1_000_000,10_000_000):
        # Hypothetical delay after the server end. Strictly before return.
        c[f'inside_with_slack_{interval}ns'] += int(a<=b<h and h+interval<d)


def compare(records,counts):
    tables = {'client':{}, 'server':{}}
    for side,key,entry in records:
        table = tables[side]
        if key in table:
            counts[side+'_duplicate'] += 1
            table[key] = None
        else:
            table[key] = entry
    pairs = Counter()
    for key,server in tables['server'].items():
        client = tables['client'].get(key)
        if server and client:
            audit(pairs,client,server)
    return dict(inventory=counts,comparison=pairs)


def run(path):
    counts = Counter()
    result = compare(spans(path,counts),counts)
    return dict(source=DOI,sha256=PIN,program=digest(Path(__file__)),**result)


if __name__=='__main__':
    save('pairs141',run(Path(sys.argv[1])),sys.argv[2:])
