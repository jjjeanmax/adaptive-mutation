"""Audit one pair of public requests. Only REST metadata, never patches or code."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
from pathlib import Path
import sys
from urllib.request import urlopen


OUT = Path(__file__).with_suffix('.json')
BASE = 'https://api.github.com/repos/openbabel/openbabel/'
NUMBERS = (2853,2854)


def check(ok):
    if not ok:
        raise ValueError('check public metadata and assumptions')


def get(url):
    with urlopen(BASE + url, timeout=30) as f:
        return json.load(f)


def read():
    with ThreadPoolExecutor(4) as pool:
        a,b,u,v = pool.map(get, ['pulls/2853','pulls/2854',
            'issues/2853/timeline?per_page=100','issues/2854/timeline?per_page=100'])
        check(max(len(u),len(v)) < 100)
        check(a['user']['login']==b['user']['login']=='crabby-rathbun')
        check(all('PQR' in x['title'] and x['commits']==x['changed_files']==1 for x in (a,b)))
        check(a['base']['ref']==b['base']['ref'])
        check(a['merged_at'] is None and not any(e['event']=='merged' for e in u))
        approved, = [e for e in v if e['event']=='reviewed' and e['state']=='approved'
                     and e['author_association']=='MEMBER']
        merged, = [e for e in v if e['event']=='merged']
        rejected, = [e for e in u if e['event']=='commented' and e['author_association']=='MEMBER'
                     and 'moot' in e['body']]
        check(approved['user']['id']!=a['user']['id'] and rejected['user']['id']!=a['user']['id'])
        check(merged['created_at']==b['merged_at'] and merged['commit_id']==b['merge_commit_sha'])
        changes = [r['head']['sha'] for r in (a,b)]
        ca,cb,cm = pool.map(get,['git/commits/'+sha for sha in changes+[merged['commit_id']]])
        check(all(len(x['parents'])==1 for x in (ca,cb)))
        check(cm['committer']['date']==b['merged_at'])
        return dict(opened=[r['created_at'] for r in (a,b)],closed=[r['closed_at'] for r in (a,b)],
                    versions=changes,parents=[x['parents'][0]['sha'] for x in (ca,cb)],
                    reviewed=approved['commit_id'],approval=approved['submitted_at'],
                    rejection_comment=rejected['created_at'],merge_time=b['merged_at'],
                    result=cm['sha'],result_parents=[x['sha'] for x in cm['parents']])


def score(x):
    first,second=x['versions']
    check(first!=second and len(set(x['parents']))==1)
    check(x['reviewed']==second and len(x['result_parents'])==2)
    check(x['result_parents'][1]==second and first not in x['result_parents'])
    check(x['closed']==[x['rejection_comment'],x['merge_time']])
    a,b,c,d,e=map(datetime.fromisoformat,x['opened']+[x['approval'],x['merge_time'],x['closed'][0]])
    check(a<b<c<d<e)
    intervals=[int((y-z).total_seconds()) for z,y in ((a,b),(b,c),(c,d),(d,e))]
    check(intervals[2]==14)
    return dict(between_openings_s=intervals[0],both_open_before_approval_s=intervals[1],
                approval_lead_s=intervals[2],other_still_open_after_merge_s=intervals[3],
                candidates_same_original_parent=len(x['versions']),
                candidates_same_approved_version=x['versions'].count(x['reviewed']))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--verify'],['--collect']))
    x=read() if sys.argv[1:] else json.loads(OUT.read_text('utf8'))['public']
    doc=dict(public=x,calculation=score(x))
    if sys.argv[1:]==['--collect']:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,indent=2,sort_keys=True)
            f.write('\n')
    check(doc==json.loads(OUT.read_text('utf8')))
    print(doc['calculation'])
