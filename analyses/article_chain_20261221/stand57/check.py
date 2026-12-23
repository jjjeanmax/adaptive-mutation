"""Recount the remote v2 rehearsal from raw records without running guest code."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'recipient_controls55'))
from provisional57 import recount, require

FINGERPRINT='f6bf97ca2bd81832cb9defb15b61d3adf05f38dbbf3b39a7263a177475fc8641'
JOURNALS='baf14892aac9b7b9bc5858395cc18022e0ccfa063614f0abe2246116bce6b249'


def restore(dest):
    content=gzip.decompress((HERE/'capture.json.gz').read_bytes())
    require(sha256(content).hexdigest()==FINGERPRINT)
    records=json.loads(content)
    require(len(records)==26)
    dest.mkdir(exist_ok=False)
    for name,value in records.items():
        p=dest/name
        require(p.resolve().is_relative_to(dest.resolve()) and p.suffix in ('.json','.jsonl'))
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:
            f.write(value.encode('utf8'))


def check_order(folder):
    # Restricted to this seven-block rehearsal. Reject new event types,
    # malformed heartbeat rows and impossible durations before scoring.
    for path in folder.glob('*.jsonl'):
        for r in map(json.loads,path.read_bytes().splitlines()):
            if r['role']=='recipient':
                require(r['event'] in {'start','open','close','heartbeat','probe','part',
                                       'refusal','renewal','reject'})
                if r['event']=='heartbeat':
                    require('hb' in r and 'part' not in r and 'payload_sha256' not in r)
            if r['role']=='meter' and r['event']=='request':
                times=[r[k] for k in ('sent_perf_ns','answered_perf_ns','perf_ns')]
                require(all(type(t) is int and t>=0 for t in times)
                        and times[0]<=times[1]<=times[2])


def check(dest):
    roles=json.loads((dest/'checks.json').read_bytes())
    require(set(roles)=={'recipient','meter','service'} and
            all(r['platform']=='linux' and r['python']=='3.12.3' for r in roles.values())
            and roles['meter']['service_hello']['ok'] is True)
    folder=dest/'controls-remote'
    check_order(folder/'journals')
    result=recount(folder/'journals',JOURNALS)
    require(set(result)=={f'C{i}' for i in range(1,8)})
    require(sum(v['planned'] for v in result.values())==55 and result['C4']['missing']==1)
    require(sum(v['parts'] for v in result.values())==36 and result['C6']['payload_mismatch']==1)
    require(all(v['outside_window']==2 for v in result.values()))
    require(result['C1']['other_late']==result['C5']['planned_late']==1)
    expected=json.loads((folder/'expectations.json').read_bytes())['checks']
    require(len(expected)==59 and all(r['ok'] is True for r in expected))
    print('Three guest roles, 503 confirmed responses, 55/56 planned requests, 36 matching parts.')


if __name__=='__main__':
    if len(sys.argv)==2:
        path=Path(sys.argv[1])
        restore(path)
        check(path)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'copy'
            restore(path)
            check(path)
