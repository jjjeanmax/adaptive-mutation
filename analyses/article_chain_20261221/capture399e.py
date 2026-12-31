"""Descriptive public metadata only, for a past, disclosed incident.
No patches, files, artifacts, URLs from pull requests, or workflow logs are fetched.
"""
from collections import Counter
import json
from pathlib import Path
import sys
import time
from datetime import datetime
from urllib.request import build_opener, Request, HTTPRedirectHandler
from urllib.error import HTTPError

BASE='https://api.github.com/repos/adoptium/marketplace-data/'
# GitHub search, is:merged created:2026-10-01..2026-12-30 on 2026-12-31.
COHORT=(336,333,332,331,330,329,328,326,325,324,323,322,321,320,319,318,317,315)
HERE=Path(__file__).resolve().parent


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None


def get(path):
    for attempt in range(3):
        try:
            request=Request(BASE+path,headers={'Accept':'application/vnd.github+json',
                                               'User-Agent':'Academic-Incident-Review'})
            with build_opener(NoRedirect()).open(request,timeout=22) as r:
                body=r.read(3_000_001)
                if len(body)>3_000_000 or r.status!=200:
                    raise ValueError('incomplete metadata')
                return json.loads(body)
        except (HTTPError,OSError) as exc:
            if isinstance(exc,HTTPError) and exc.code<500:
                raise RuntimeError(f'metadata unavailable ({exc.code})') from None
            if attempt==2:
                raise
            time.sleep(2**attempt)


def delta(b,a):
    return int((datetime.fromisoformat(b)-datetime.fromisoformat(a)).total_seconds())


def main(verify):
    stats = {'target':Counter(), 'others':Counter()}
    ids = set()
    for number in COHORT:
        pr=get(f'pulls/{number}')
        if pr['number']!=number or not pr['merged'] or not pr['merged_by']:
            raise ValueError('not merged')
        reviews=get(f'pulls/{number}/reviews?per_page=100')
        if len(reviews)>=100:
            raise ValueError('incomplete reviews')
        ids.add(pr['id'])
        own = pr['user']['id']==pr['merged_by']['id']
        same = pr['user']['login']=='adoptium-bot'
        approved = any(r.get('state')=='APPROVED' and r.get('submitted_at')
                       and r.get('user') and r['user']['id']!=pr['user']['id']
                       and r.get('commit_id')==pr['head']['sha']
                       and r['submitted_at'] < pr['merged_at'] for r in reviews)
        elapsed = delta(pr['merged_at'],pr['created_at'])
        bucket = stats['target' if number==336 else 'others']
        bucket.update(n=1,self_merge=int(own), same_identity=int(same),
                      reviews=len(reviews), no_reviews=int(not reviews),
                      prior_approval=int(approved), no_approval_self=int(own and not approved),
                      no_approval_same=int(same and not approved),
                      same_self=int(same and own), faster_or_equal=int(elapsed<=126))
        if number==336:
            header = dict(created=pr['created_at'],merged=pr['merged_at'],
                          elapsed_s=elapsed)
            target_head = pr['head']['sha']
            target_merge = pr['merge_commit_sha']
        print('checked',len(ids),flush=True)
    if len(ids)!=len(COHORT):
        raise ValueError('duplicate')
    runs=get('actions/runs?created=2026-12-24&per_page=100')
    if len(runs['workflow_runs'])!=runs['total_count']:
        raise ValueError('incomplete workflow metadata')
    events=[]
    for run in runs['workflow_runs']:
        attached = any(pr.get('number')==336 for pr in (run.get('pull_requests') or []))
        head = run.get('head_sha')==target_head
        merge = run.get('head_sha')==target_merge
        if not (attached or head or merge):
            continue
        events.append(dict(id=run['id'], by_number=attached, by_source=head,
                           by_merge=merge,event=run['event'],
                           created=run['created_at'], started=run['run_started_at'],
                           attempt=run['run_attempt'],result=run.get('conclusion')))
    report=dict(summary=stats,window=header,runs=sorted(events,key=lambda e:e['id']),
                day_total=runs['total_count'])
    out=HERE/'results399e.json'
    if verify:
        if report!=json.loads(out.read_text('utf8')):
            raise ValueError('metadata changed')
    else:
        with out.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    print(json.dumps(report))


if __name__=='__main__':
    if sys.argv[1:] not in (['--collect'],['--verify']):
        raise SystemExit('specify --collect or --verify')
    main(sys.argv[1:]==['--verify'])
