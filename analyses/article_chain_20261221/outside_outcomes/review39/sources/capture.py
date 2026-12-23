"""Read public GitHub metadata, excluding review bodies, personal and account identifiers."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
DOGMA, LIGHT = 'EndogenAI/dogma', 'lightspeedwp/.github'
GROUPS = {DOGMA: ('main','2026-03-30..2026-05-02',(563,),(556,557,563,564,566)),
          LIGHT: ('develop','2026-09-28..2026-09-30',(3682,3604),(3685,3665,3682,3604,3690,3689))}
REVERT = '6dcadfd2891b4513ddc55875347d0f6a9a9a02b3'
HASHES = {'events.json':'131f65bdf82aa3b2b0751994c7a96561566a4187a0efa9679dc5f89fb73eed82',
          'revert.json':'7234db5123ba2fa0fc0d4bc3fbd6a58464439fc3b7471b6e225b11e72a129721'}


def get(path):
    q = Request('https://api.github.com/'+path,
                headers={'User-Agent':'approval-history-aggregate-research',
                         'Accept':'application/vnd.github+json'})
    with urlopen(q,timeout=22) as r:
        return json.load(r),'rel="next"' in r.headers.get('Link','')


def pages(path):
    data = []
    for i in range(1,6):
        rows,more = get(path+f'?per_page=100&page={i}')
        data.extend(rows)
        if not more:
            return data
    raise ValueError('incomplete page set')


def selection(repo):
    branch,dates,targets,expected = GROUPS[repo]
    query = f'repo:{repo} is:pr is:merged base:{branch} merged:{dates}'
    results,more = get('search/issues?'+urlencode({'q':query,'per_page':100}))
    if more or results['incomplete_results'] or results['total_count']!=len(results['items']):
        raise ValueError('incomplete search')
    pairs = sorted((x['pull_request']['merged_at'],x['number']) for x in results['items'])
    if len(set(t for t,_ in pairs))!=len(pairs):
        raise ValueError('timestamp tie')
    numbers = [n for _,n in pairs]
    low,high = numbers.index(targets[0]),numbers.index(targets[-1])
    if tuple(numbers[low-2:high+3])!=expected:
        raise ValueError('different surrounding sequence')
    return dict(repo=repo,branch=branch,dates=dates,total=len(numbers),
                selected=[[n,t] for t,n in pairs[low-2:high+3]])


def pull(repo,n):
    if n not in GROUPS[repo][3]:
        raise ValueError('outside selection')
    row,_ = get(f'repos/{repo}/pulls/{n}')
    return repo,n,row['base']['ref'],row['created_at'],row['merged_at'],row['head']['sha'],\
        row['merge_commit_sha'],row['user']['id']


def review_rows(items,author):
    reviews = []
    by_id = {}
    for item in items:
        who = item.get('user') or {}
        if item['id'] in by_id:
            raise ValueError('duplicate review id')
        state = item['state'].upper()
        kind = who.get('type','Unknown')
        same = who['id']==author if who.get('id') and author else None
        row = [state,item['submitted_at'],item['commit_id'],kind,same,
               who.get('login')=='coderabbitai[bot]']
        reviews.append(row)
        by_id[item['id']] = row
    return reviews,by_id


def combine(timeline_reviews,submitted):
    """Keep the original projection. Only the timeline supplied revision IDs."""
    pending = [[state,t,None,kind,same,bot] for state,t,_,kind,same,bot in submitted]
    for rev in timeline_reviews:
        key = [*rev[:2],None,*rev[3:]]
        if pending.count(key)!=1:
            raise ValueError('ambiguous timeline review')
        pending.remove(key)
    if any(r[0]!='COMMENTED' for r in pending):
        raise ValueError('decision absent from timeline')
    return sorted(timeline_reviews+pending,key=lambda r:r[1])


def project(meta):
    repo,n,branch,created,merged,head,merge,author = meta
    if n not in GROUPS[repo][3] or branch!=GROUPS[repo][0] or not created<merged:
        raise ValueError('metadata mismatch')
    seq = pages(f'repos/{repo}/issues/{n}/timeline')
    timeline_reviews,_ = review_rows((x for x in seq if x['event']=='reviewed'),author)
    reviews,by_id = review_rows(pages(f'repos/{repo}/pulls/{n}/reviews'),author)
    reviews = combine(timeline_reviews,reviews)
    dismissals = []
    merge_events = []
    for item in seq:
        if item['event']=='merged':
            merge_events.append([item['created_at'],item.get('commit_id')])
        if item['event']=='review_dismissed':
            r = item['dismissed_review']
            rev = by_id[r['review_id']]
            dismissals.append([item['created_at'],r['state'],rev[1],rev[2],r.get('dismissal_commit_id')])
    comments = pages(f'repos/{repo}/pulls/{n}/comments')
    if len({x['id'] for x in comments})!=len(comments):
        raise ValueError('duplicate inline id')
    inline = sorted([x['created_at'],x['commit_id']==head] for x in comments)
    return dict(repo=repo,n=n,branch=branch,created=created,merged=merged,head=head,merge=merge,
                reviews=reviews,dismissals=dismissals,inline=inline,merge_events=merge_events,
                timeline_reviews=timeline_reviews)


def trees():
    records = []
    rev = REVERT
    for _ in range(3):
        data,_ = get(f'repos/{DOGMA}/git/commits/{rev}')
        if data['sha']!=rev:
            raise ValueError('unexpected commit')
        parents = [p['sha'] for p in data['parents']]
        records.append(dict(commit=rev,parents=parents,tree=data['tree']['sha'],
                            committer_time=data['committer']['date']))
        rev = parents[0]
    return records


def collect(metadata):
    selected = [selection(r) for r in GROUPS]
    rows = []
    for m in metadata:
        row = project(m)
        print(row['n'],len(row['reviews']),len(row['dismissals']),len(row['inline']),len(row['merge_events']),flush=True)
        rows.append(row)
    if [(r['repo'],r['n'],r['merged']) for r in rows]!=[
            (s['repo'],n,t) for s in selected for n,t in s['selected']]:
        raise ValueError('metadata order')
    return dict(rows=rows,selection=selected)


def check(ok):
    if not ok:
        raise ValueError('archive mismatch')


def verify():
    docs = {}
    for name,digest in HASHES.items():
        raw = (ROOT/name).read_bytes().replace(b'\r\n',b'\n')
        check(sha256(raw).hexdigest()==digest)
        docs[name] = json.loads(raw)
    rows = docs['events.json']['rows']
    check([sum(len(r[k]) for r in rows) for k in ('reviews','timeline_reviews','dismissals',
                                                  'inline','merge_events')]==[79,29,4,109,11])
    check(Counter((s[3],s[5],s[4]) for r in rows for s in r['reviews'] if not s[2])
          =={('User',False,True):41,('Bot',True,False):9})
    check([(r['repo'],r['n']) for r in rows]==[(repo,n) for repo,v in GROUPS.items() for n in v[3]])
    check([(r['repo'],r['n'],r['merged']) for r in rows]==[
        (s['repo'],n,t) for s in docs['events.json']['selection'] for n,t in s['selected']])
    for r in rows:
        check(r['branch']==GROUPS[r['repo']][0] and r['created']<r['merged'])
        check(r['merge_events']==[[r['merged'],r['merge']]])
        check(combine(r['timeline_reviews'],r['reviews'])==r['reviews'])
        lost = Counter((x[1],x[2]) for x in r['reviews'] if x[0]=='DISMISSED')
        for at,previous,submitted,commit,_ in r['dismissals']:
            check(lost[submitted,commit]==1 and submitted<at and previous in ('approved','changes_requested'))
            lost[submitted,commit]-=1
        check(sum(lost.values())=={3682:1,3604:3}.get(r['n'],0))
    revert,merge,base = docs['revert.json']
    check(revert['commit']==REVERT and revert['parents']==[merge['commit']])
    check(merge['commit']==rows[2]['merge'] and merge['parents'][0]==base['commit'])
    check(base['tree']==revert['tree']!=merge['tree'])
    return docs


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live',action='store_true',help='recheck current public REST metadata')
    args = parser.parse_args()
    docs = verify()
    if args.live:
        all_data = collect(pull(r,n) for r,group in GROUPS.items() for n in group[3])
        check(docs=={'events.json':all_data,'revert.json':trees()})
    print('matched')
