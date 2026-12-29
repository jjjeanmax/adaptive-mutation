"""Copilot approvals and observed use. Offline by default. Optional public API check by index."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).parent.resolve()
FROZEN = HERE/'revision300e.json'
PROOF = HERE/'copilot302e.json'


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation, changed public record or incomplete response')


def live(i):
    # Reconnect an index to the original public selection only in memory.
    from check300e import study
    sys.path.insert(0,str(HERE.parents[1]/'.venv/arena254/deps'))
    import agent_sources300e as src
    import requests
    _,sample = study(*src.rows())
    url,row = list(sample.items())[i]
    repo,num = url.split('github.com/')[1].split('/pull/')
    head = row['head']
    at = max(row['approved'])
    span = row['merged']-at
    def sec(t):
        return int(datetime.fromisoformat(t.replace('Z','+00:00')).timestamp())-at
    def get(path):
        r = requests.get('https://api.github.com/repos/'+repo+'/'+path,timeout=20)
        if r.status_code != 200:
            raise RuntimeError(f'No public record available, HTTP {r.status_code}')
        data = r.json()
        if 'next' in r.links:
            # Commit pagination covers the file list only. No file data used.
            check(isinstance(data,dict) and 'parents' in data and 'commit' in data)
        return data
    t = get('issues/'+num+'/timeline?per_page=50')
    e = get('issues/'+num+'/events?per_page=100')
    a, = [v for v in t if v['event']=='reviewed' and v['state']=='approved'
          and v.get('commit_id')==head and sec(v['submitted_at'])==0]
    m, = [v for v in t if v['event']=='merged' and sec(v['created_at'])==span]
    check([v for v in t if v['event']=='committed'][-1]['sha']==head)
    receiver = [v for v in t if v['event']=='ready_for_review'
                and 0<sec(v['created_at'])<span]
    check(all(v['actor']['id']==a['user']['id'] for v in receiver))
    mid = [v for v in e if 0<sec(v['created_at'])<span]
    check(all(v['event'] in ('ready_for_review','review_requested')
              and v.get('commit_id') is None for v in mid))
    check(sum(v['event']=='ready_for_review' for v in mid)==len(receiver))
    check(all(v.get('commit_id') is None for v in e if v['event']=='deployed'))
    merge = get('commits/'+m['commit_id'])
    approved = get('commits/'+head)
    check(merge['sha']==m['commit_id'] and approved['sha']==head)
    check(get('actions/runs?head_sha='+head+'&per_page=10')['total_count']==0)
    check(get('commits/'+head+'/check-runs?filter=all&per_page=10')['total_count']==0)
    check(get('commits/'+head+'/statuses?per_page=60')==[])
    dep = get('deployments?sha='+head+'&per_page=100')
    deploy_states = []
    for r in dep:
        check(r['sha']==head)
        st = get('deployments/'+str(r['id'])+'/statuses?per_page=100')
        deploy_states.append([sec(r['created_at']),[[v['state'],sec(v['created_at'])] for v in st]])
    return dict(index=i, timeline=len(t), events=len(e), approval_to_merge=span,
                finished_before=sum(v['event']=='copilot_work_finished' and
                                    sec(v['created_at'])<0 for v in t),
                approved_last=True, approver_merges=a['user']['id']==m['actor']['id'],
                ready_by_approver=[sec(v['created_at']) for v in receiver],
                additional_review=[sec(v['created_at']) for v in mid if v['event']=='review_requested'],
                head_parent=any(v['sha']==head for v in merge['parents']),
                equal_tree=merge['commit']['tree']['sha']==approved['commit']['tree']['sha'],
                deployed_events=[sec(v['created_at']) for v in e if v['event']=='deployed'],
                deployments=deploy_states, linked_in_window=0, runs=0, checks=0, statuses=0)


def validate(rows):
    anchor = FROZEN.read_bytes().replace(b'\r\n',b'\n')
    check(hashlib.sha256(anchor).hexdigest()=='e7bd1ca0c5732e66092737b2ee6e227792c6613b0a3416ae88f7b17645df6897')
    ref = json.loads(anchor)['rows']
    check([i for i,v in enumerate(ref) if v['status']=='matched']==[r['index'] for r in rows])
    metrics = Counter()
    for r in rows:
        check(0<r['timeline']<50 and 0<r['events']<100 and r['approved_last'])
        check(r['finished_before']>0)
        check(all(0<s<r['approval_to_merge'] for k in ('ready_by_approver','additional_review') for s in r[k]))
        check(not any(r[k] for k in ('runs','checks','statuses','linked_in_window')))
        metrics.update(timeline=r['timeline'],events=r['events'],finished=r['finished_before'],
                       same=r['approver_merges'],ready=len(r['ready_by_approver']),
                       request=len(r['additional_review']),deployment_events=len(r['deployed_events']),
                       parent=r['head_parent'],tree=r['equal_tree'],
                       tree_without_parent=(r['equal_tree'] and not r['head_parent']),
                       ready_parent=bool(r['ready_by_approver']) and r['head_parent'])
    gaps = [r['approval_to_merge'] for r in rows]
    metrics.update(n=len(rows),median=median(gaps),minimum=min(gaps),maximum=max(gaps))
    check([r['deployments'] for r in rows if r['deployments']]==[[[-22,[['failure',-22]]]]])
    check(rows[0]['deployed_events']==[-662,-22] and rows[0]['approval_to_merge']==24)
    return dict(metrics)


if __name__=='__main__':
    rows = json.loads(PROOF.read_bytes())
    totals = validate(rows)
    print(totals)
    if len(sys.argv)>1:
        check(sys.argv[1]=='--live' and len(sys.argv)==3)
        idx = int(sys.argv[2])
        frozen, = [r for r in rows if r['index']==idx]
        check(live(idx)==frozen)
        print('Live check matches the frozen observation.')
