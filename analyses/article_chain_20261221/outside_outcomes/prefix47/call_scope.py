"""Passive request identity audit. No cloud calls, labels, command payloads or raw IDs in output."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'cloud30'))
from role_limit import read, aws, azure, require
sys.path.insert(0, str(HERE.parents[3] / 'experiments' / 'article2-attack-state-lab-v02'
                       / 'workflow_phase_link_public'))
from cloudtrail_reads import audit as ariel

MODES = {
    'requested': ('requestID',),
    'service': ('requestID', 'eventSource'),
    'operation': ('requestID', 'eventSource', 'eventName', 'recipientAccountId', 'awsRegion'),
    'visible': ('requestID', 'eventSource', 'eventName', 'recipientAccountId', 'awsRegion',
                'eventTime', 'userIdentity', 'requestParameters'),
}
SAVED = HERE / 'call_scope.json'


def key(row, name):
    return json.dumps([name in row, row.get(name)], sort_keys=True, allow_nan=False)


def present(row, field):
    return type(row.get(field)) is str and bool(row[field].strip())


def split(rows, fields):
    groups = defaultdict(list)
    for r in rows:
        groups[tuple(key(r,n) for n in fields)].append(r)
    sizes = Counter(map(len,groups.values()))
    repeated = [v for v in groups.values() if len(v)>1]
    return dict(groups=len(groups), multiplicity={str(k):v for k,v in sorted(sizes.items())},
                repeated=len(repeated), rows_in_repeats=sum(map(len,repeated)),
                distinct_shared=sum(all(present(x,'sharedEventID') for x in g)
                                    and len({x['sharedEventID'] for x in g})==len(g) for g in repeated),
                distinct_results=sum(all(x.get('responseElements') is not None for x in g)
                                     and len({key(x,'responseElements') for x in g})==len(g) for g in repeated))


def count(rows, fields):
    return {f:dict(populated=sum(present(r,f) for r in rows),
                   distinct=len({r[f] for r in rows if present(r,f)})) for f in fields}


def cloud(rows):
    by_id = {}
    for r in rows:
        require(present(r,'eventID'),'missing event identity')
        require(by_id.setdefault(r['eventID'], r)==r, 'conflicting copies')
    dedup = list(by_id.values())
    indexed = [r for r in dedup if present(r,'requestID')]
    return dict(rows=len(rows), events=len(dedup), request_rows=len(indexed),
                fields=count(dedup, ['eventID','requestID','sharedEventID']),
                partitions={n:split(indexed,fields) for n,fields in MODES.items()})


def validate(result):
    for study in ('test','incident'):
        case = result[study]
        n = case['request_rows']
        require(case['rows'] >= case['events'] >= n >= 0, 'coverage')
        require(case['fields']['eventID']['distinct']==case['events'], 'event counts')
        require(case['fields']['requestID']['populated']==n, 'request counts')
        previous = case['fields']['requestID']['distinct']
        for field in MODES:
            r = case['partitions'][field]
            h = {int(k):v for k,v in r['multiplicity'].items()}
            require(all(k>0 and type(v) is int and v>0 for k,v in h.items()),'multiplicity')
            require(previous <= sum(h.values()) == r['groups'] and
                    sum(k*v for k,v in h.items()) == n, 'inconsistent partition')
            require(r['rows_in_repeats'] == n-h.get(1,0) and
                    r['groups'] == h.get(1,0)+r['repeated'], 'repeat counts')
            for k in ('distinct_results','distinct_shared'):
                require(0 <= r[k] <= r['repeated'], 'unverified difference')
            previous = r['groups']
    require(result['azure']['rows']==166 and result['azure']['all']==727,'azure coverage')


def recalculate():
    with urlopen(ariel.URL,timeout=60) as response:
        blob = response.read(4587425)
    require(sha256(blob).hexdigest()==ariel.DIGEST, 'different test sample')
    with ZipFile(BytesIO(blob)) as archive:
        rows = json.loads(archive.read('merged_cloudtrail.json'))['Records']
    real = read(aws.URL, aws.SIZE, aws.SHA256)
    azure_all = read(azure.URL, 8088, azure.PIN)
    vault = [r for r in azure_all if r['category']=='AuditEvent']
    return dict(test=cloud(rows), incident=cloud(real),
                azure=dict(rows=len(vault),all=len(azure_all),fields=count(vault,['correlationId'])),
                fingerprints=dict(test=ariel.DIGEST,incident=aws.SHA256,azure=azure.PIN))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--online',action='store_true')
    parser.add_argument('--record',action='store_true')
    args = parser.parse_args()
    if args.online:
        result = recalculate()
        validate(result)
        if args.record:
            with SAVED.open('x',encoding='utf-8') as out:
                json.dump(result,out,sort_keys=True,indent=2)
                out.write('\n')
        require(json.loads(SAVED.read_bytes())==result,'aggregate differs')
    elif args.record:
        parser.error('record requires online')
    result = json.loads(SAVED.read_bytes())
    validate(result)
    require(result['fingerprints']==dict(test=ariel.DIGEST,incident=aws.SHA256,azure=azure.PIN),'pins')
    print(result['test']['partitions'])
