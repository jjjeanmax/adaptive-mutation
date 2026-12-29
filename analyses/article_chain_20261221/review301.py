"""Audit public review evidence, per run. Do not retain identities or free text."""
import json
from datetime import datetime
from pathlib import Path
import sys
import urllib.error
import urllib.request

HERE = Path(__file__).parent
OUTPUT = HERE / 'reviews301.json'
ROOT = 'https://api.github.com/repos/jikig-ai/soleur/actions/runs/'


def read_public(path):
    try:
        with urllib.request.urlopen(ROOT + path, timeout=16) as response:
            if 'rel="next"' in response.headers.get('Link',''):
                return 'incomplete',None
            return 'ok',json.load(response)
    except urllib.error.HTTPError as e:
        return 'http_' + str(e.code),None


def check(ok):
    if not ok:
        raise ValueError('inconsistent evidence')


def measure(row):
    path = str(row['id'])
    record = dict(number=row['run_number'])
    record['details'], info = read_public(path)
    active = None
    if info is not None:
        check(info['id']==row['id'] and info['run_attempt']==row['run_attempt']
              and info['created_at']==row['created_at'] and info['workflow_id']==278767383
              and info['event']=='workflow_dispatch')
        active = {info[k]['id'] for k in ('actor','triggering_actor') if info.get(k)}
        record['same_initiator'] = len(active)==1
    record['history'],reviews = read_public(path+'/approvals')
    start = datetime.fromisoformat(row['jobs'][1][1].replace('Z','+00:00'))
    if reviews is not None:
        check(isinstance(reviews,list))
        record['decisions'] = []
        for review in reviews:
            reviewer = (review.get('user') or {}).get('id')
            stamp = review.get('submitted_at')
            earlier = None
            if stamp:
                earlier = datetime.fromisoformat(stamp.replace('Z','+00:00')) < start
            record['decisions'].append(dict(approved=review.get('state')=='approved',
                different=(reviewer not in active) if active and reviewer else None,
                known_before=earlier))
    record['artifacts'],products = read_public(path+'/artifacts?per_page=100')
    if products is not None:
        check(len(products['artifacts'])==products['total_count'])
        record['results'] = []
        for obj in products['artifacts']:
            link = obj.get('workflow_run') or {}
            exact = None if info is None else bool(link.get('id')==row['id']
                      and info.get('head_sha') and info['head_sha']==link.get('head_sha'))
            record['results'].append(dict(exact=exact,digest=bool(obj.get('digest')),
                before=datetime.fromisoformat(obj['created_at'].replace('Z','+00:00')) < start))
    return record


def main():
    check(sys.argv[1:] in ([],['--collect']))
    runs = json.loads((HERE/'outside_outcomes/soleur50/events.json').read_bytes())['runs']
    if sys.argv[1:]:
        check(not OUTPUT.exists())
        captured = [measure(x) for x in runs]
        with OUTPUT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(captured,f,sort_keys=True,indent=2)
            f.write('\n')
    connector = json.loads((HERE/'connector301.json').read_bytes())
    for row,rec,public in zip(runs,json.loads(OUTPUT.read_bytes()),connector,strict=True):
        check((row["id"],row["run_number"],row["run_attempt"],row["created_at"],278767383)
              == tuple(public[k] for k in ("id","number","attempt","created","workflow")))
        check(public["same_initiator"] and public["history"]==public["artifacts"]==0)
        check(row['run_number']==rec['number'])
        for source,target in [('history','decisions'),('artifacts','results')]:
            if target in rec:
                check(rec[target] == [])
            check((rec[source]=='ok')==(target in rec))
        print(rec['number'],rec['details'],rec['history'],rec['artifacts'],
              public["history"],public["artifacts"])


if __name__=='__main__':
    main()
