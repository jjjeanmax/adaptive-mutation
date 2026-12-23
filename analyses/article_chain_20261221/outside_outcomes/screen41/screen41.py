"""Fledge incident. GitHub public metadata only, without credentials or repository code."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.request import urlopen


HERE = Path(__file__).parent
SNAPSHOT = HERE / 'public.json'
API = 'https://api.github.com/repos/HugoXK/fledge/'
REPORTS = {7444718307: 'lead', 7444857563: 'finding', 7449540497: 'correction'}
HEAD = {1611: '1fcc753bd4bc50b3655bda708249de0021aeeda5',
        1631: '24f6989072544ca1c4577f65675903470878d75e'}
PATHS = ('changelog.d/1606-1590-redaction-approval.security.md', 'scripts/lib/approval-line.mjs',
         'scripts/lib/redact-shapes.mjs', 'test/approval-line.test.ts', 'test/redact.test.ts')


def require(flag, message):
    if not flag:
        raise ValueError(message)


def read(path):
    with urlopen(API + path, timeout=30) as res:
        require(res.status == 200 and 'rel="next"' not in res.headers.get('Link',''), 'partial page')
        raw = res.read(12_000_001)
        require(len(raw) <= 12_000_000, 'size limit')
        return json.loads(raw)


def actor(user):
    return {'HugoXK': 'A', 'HugoXK-bot': 'B'}[user['login']]


def commit(sha):
    obj = read('git/commits/'+sha)
    require(obj['sha']==sha and len(obj['parents'])==1, 'commit')
    return {'id':sha, 'parent':obj['parents'][0]['sha'], 'tree':obj['tree']['sha']}


def objects(tree):
    data = read('git/trees/'+tree+'?recursive=1')
    require(data['sha']==tree and not data['truncated'], 'partial tree')
    rows = {r['path']:r['sha'] for r in data['tree'] if r['type']=='blob'}
    return [rows.get(p) for p in PATHS]


def collect(number):
    pr = read(f'pulls/{number}')
    tip = HEAD[number]
    require(pr['head']['sha']==tip and pr['merged'] and pr['base']['ref']=='main', 'merge')
    merged = commit(pr['merge_commit_sha'])
    before = commit(merged['parent'])
    msgs = []
    for c in read(f'issues/{number}/comments?per_page=100'):
        line = (c['body'] or '').strip().partition('\n')[0]
        if c['id'] in REPORTS:
            kind = REPORTS[c['id']]
        elif line.startswith('Owner approval ') and tip in line:
            kind = 'order'
        elif line.startswith('Authorized-by: Chief') and tip in line:
            kind = 'delegated'
        else:
            continue
        msgs.append(dict(id=c['id'], kind=kind, created=c['created_at'], updated=c['updated_at'],
                         account=actor(c['user'])))
    reviews = [dict(id=r['id'],at=r['submitted_at'],account=actor(r['user']))
               for r in read(f'pulls/{number}/reviews?per_page=100')
               if r['commit_id']==tip and r['state']=='APPROVED']
    checks = read(f'commits/{tip}/check-runs?per_page=100&filter=all')
    require(len(checks['check_runs'])==checks['total_count'],'check count')
    gates = [dict(id=g['id'],name=g['name'],at=g['completed_at'],result=g['conclusion'])
             for g in checks['check_runs'] if g['head_sha']==tip
             and g['name'] in ('approval-line','review-gate')]
    return dict(pr=number,tip=tip,opened=pr['created_at'],time=pr['merged_at'],
                actor=actor(pr['merged_by']),comments=msgs,reviews=reviews,
                gates=sorted(gates,key=lambda g:g['id']),merged=merged,before=before,
                previous=objects(before['tree']),current=objects(merged['tree']))


def snapshot():
    return dict(pair=[collect(i) for i in HEAD],
                proposed=[commit(HEAD[1631]),commit('b6a66bfd318d4ac3520a1b8fd5bff9fe31e122bf')])


def seconds(later, earlier):
    def parse(stamp):
        require(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',stamp), 'clock')
        return datetime.fromisoformat(stamp)
    return int((parse(later)-parse(earlier)).total_seconds())


def observations(r):
    # The merge actor is disclosed afterwards. It does not enter this projection.
    def prior(at):
        return seconds(at,r['opened'])>=0 and seconds(r['time'],at)>0
    reviews = [v for v in r['reviews'] if prior(v['at'])]
    orders = [c for c in r['comments'] if c['kind']=='order' and prior(c['created'])
              and c['updated']==c['created']]
    gates = {k:max((g for g in r['gates'] if g['name']==k and prior(g['at'])),
                   key=lambda g:g['at'],default={}) for k in ('review-gate','approval-line')}
    same = {a['account'] for a in reviews} & {c['account'] for c in orders}
    return dict(reviewers=len({a['account'] for a in reviews}),order=bool(orders),
                same_account=bool(same),gates={k:v.get('result') for k,v in gates.items()},
                order_lead_s=[seconds(r['time'],c['created']) for c in orders],
                gate_lead_s=[seconds(r['time'],g['at']) for g in gates.values() if g],
                delegation_lead_s=[seconds(r['time'],c['created']) for c in r['comments']
                                   if c['kind']=='delegated' and c['updated']==c['created']
                                   and prior(c['created'])])


def verify(data):
    a,b = data['pair']
    for r,n in zip((a,b),HEAD,strict=True):
        require(r['pr']==n and r['tip']==HEAD[n] and seconds(r['time'],r['opened'])>0,'wrong PR')
        require(r['merged']['parent']==r['before']['id'], 'parent')
        for side in ('previous','current'):
            require(len(r[side])==len(PATHS) and all(v is None or re.fullmatch('[a-f0-9]{40}',v)
                                                      for v in r[side]), 'objects')
    require(a['current']==b['previous'] and a['previous']==b['current'] and
            all(x!=y for x,y in zip(a['previous'],a['current'])), 'path-level restoration')
    require([p['id'] for p in data['proposed']]==[b['tip'],'b6a66bfd318d4ac3520a1b8fd5bff9fe31e122bf']
            and all(p['parent']==a['merged']['id'] and p['tree']==a['before']['tree']
                    for p in data['proposed']), 'proposed trees')
    reports = {c['id']:seconds(c['created'],r['time']) for r in (a,b) for c in r['comments']
               if c['kind'] in REPORTS.values()}
    require(set(reports)==set(REPORTS) and min(reports.values())>0,'later reports')
    require(seconds(b['time'],a['time'])>0,'restoration before change')
    same_executor = [any(c['kind']=='order' and c['updated']==c['created']
                         and c['account']==r['actor'] and seconds(r['time'],c['created'])>0
                         for c in r['comments']) for r in (a,b)]
    return dict(observed=[observations(r) for r in (a,b)],after_s=reports,
                elapsed_s=seconds(b['time'],a['time']),restored_paths=len(PATHS),
                approval_account_merged=same_executor,
                restored_tree=a['before']['tree']==b['merged']['tree'])


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true')
    args = parser.parse_args()
    saved = json.loads(SNAPSHOT.read_text(encoding='utf-8'))
    if args.live:
        require(saved==snapshot(),'public data differ')
    print(json.dumps(verify(saved),indent=2))
