"""Exact matches in two anonymised Azure event roles. Never emit raw events."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
from io import BytesIO
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
from urllib.request import urlopen

from prefix import paired, require

HERE = Path(__file__).parent
URL = ('https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/'
       '2200180bcb1874b16d3c5dfe8f8a11c09fb43d5d/lab/datasets/'
       'azure-stolen-service-principal-intrusion/events.jsonl.gz')
PIN = 'fdabbf304fbe8c9b1bd596ca74af1983e2130f8035e1cdba452121b757be1221'
MODES = ('operation','resource','uri','response')
ROLES = ('attacker','responder')
RANGES = [ip_network(n) for n in ('203.0.113.0/24','198.51.100.0/24')]


def project(items):
    totals=Counter()
    bins=[defaultdict(lambda:[[],[]]) for _ in MODES]
    hints=0
    for v in items:
        if v['category']!='AuditEvent':
            continue
        i=ROLES.index(v['label'])
        totals[i]+=1
        # Diagnostic only. No addresses in the grouping keys.
        hints+=int(ip_address(v['callerIpAddress']) in RANGES[i])
        date=datetime.fromisoformat(v['time'].replace('Z','+00:00'))
        require(date.tzinfo is not None,'missing timezone')
        millis=int(date.timestamp())*1000+date.microsecond//1000
        require(date.microsecond%1000==0,'millisecond resolution')
        parts=(v.get('operationName'),v.get('resourceId'),v.get('properties',{}).get('requestUri'),
               v.get('resultSignature'))
        key=()
        for table,value in zip(bins,parts):
            if type(value) not in (str,int) or value=='':
                break
            key+=((type(value),value),)
            table[key][i].append(millis)
    report=dict(counts=[totals[0],totals[1]],address_diagnostic=hints)
    for name,table in zip(MODES,bins):
        shared=[(sorted(a),sorted(b)) for a,b in table.values() if a and b]
        report[name]=dict(used=sum(len(a)+len(b) for a,b in table.values()),
                          groups=len(table),mixed=len(shared),
                          overlap=[sum(len(x[i]) for x in shared) for i in [0,1]],
                          pairs=sum(min(len(a),len(b)) for a,b in shared),
                          within=sum(paired(a,b,300000) for a,b in shared))
    return report


def online():
    with urlopen(URL,timeout=30) as f:
        data=f.read(8089)
    require(len(data)==8088 and sha256(data).hexdigest()==PIN,'archive changed')
    with gzip.GzipFile(fileobj=BytesIO(data)) as f:
        return project(json.loads(line) for line in f)


def audit(data):
    require(data['counts']==[149,17] and 0<=data['address_diagnostic']<=166,'scope')
    used,within,pairs,counts=166,17,17,data['counts']
    for name in MODES:
        row=data[name]
        require(0<=row['used']<=used and 0<=row['mixed']<=row['groups']<=row['used']
                and row['mixed']<=row['pairs']<=min(row['overlap'])
                and sum(row['overlap'])<=row['used']
                and 0<=row['within']<=row['pairs']<=pairs and row['within']<=within
                and all(a<=b for a,b in zip(row['overlap'],counts)), 'invalid refinement')
        used,within,pairs,counts=row['used'],row['within'],row['pairs'],row['overlap']


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--online',action='store_true')
    args=parser.parse_args()
    saved=json.loads((HERE/'azure_totals.json').read_text('utf8'))
    audit(saved)
    if args.online:
        require(saved==online(),'event replay mismatch')
    print(saved)
