"""One-off or repeated, read-only capture, public GitHub REST metadata only."""
import argparse
import json
from pathlib import Path
from urllib.request import Request, urlopen

API = 'https://api.github.com/repos/OpenResilienceInitiative/ORISO-Frontend/pulls/'
BASE = Path(__file__).parent
FIRST = (1423, 1710, 2317, 2382, 2385, *range(2403, 2417), 2420, *range(2423, 2431), 2443)
SECOND = (2732, 2735, 2737, 2739, 2741, 2743, *range(2747, 2758), *range(2761, 2764),
          2765, 2768, 2770, 2778)
CHANGE = 2455
ALL = (*FIRST, CHANGE, *SECOND)


def get(number, reviews):
    if number not in ALL:
        raise ValueError('outside plan')
    path = f'{number}/reviews?per_page=100' if reviews else str(number)
    request = Request(API+path, headers={'Accept':'application/vnd.github+json',
                                        'User-Agent':'ORISO-aggregate-review-audit'})
    with urlopen(request, timeout=30) as response:
        if 'rel="next"' in response.headers.get('Link',''):
            raise ValueError('more pages, do not truncate')
        return json.load(response)


def convert(row, author_id):
    who = row.get('user') or {}
    kind = who.get('type') or 'Unknown'
    if kind not in ('Bot','User'):
        kind = 'Unknown'
    same = who['id']==author_id if who.get('id') and author_id else None
    return [row['state'],row['submitted_at'],row['commit_id'],kind,same]


def review_rows(number, author_id):
    raw = get(number,True)
    if len({item['id'] for item in raw})!=len(raw):
        raise ValueError('duplicate review')
    return [convert(item,author_id) for item in raw]


def metadata(number):
    entry = get(number,False)
    return [entry['number'],entry['base']['ref'],entry['merged'],entry['merged_at'],
            entry['head']['sha'],entry['merge_commit_sha'],entry['created_at'],entry['user']['id']]


def collect(rows):
    if [m[0] for m in rows]!=list(ALL):
        raise ValueError('plan')
    for n,branch,merged,stamp,head,sha,created,author in rows:
        if branch!='dev' or merged is not True:
            raise ValueError('unexpected outcome')
        reviews = review_rows(n,author)
        yield dict(n=n,branch=branch,created=created,merged=stamp,head=head,merge=sha,reviews=reviews)


def fetch_related(number, head, author_id):
    root = API.removesuffix('pulls/')
    def pages(path, key=None):
        data=[]
        for page in (1,2):
            join = '&' if '?' in path else '?'
            req = Request(root+path+join+f'per_page=100&page={page}',
                          headers={'Accept':'application/vnd.github+json',
                                   'User-Agent':'ORISO-aggregate-review-audit'})
            with urlopen(req, timeout=30) as resp:
                body = json.load(resp)
                data.extend(body[key] if key else body)
                if 'rel="next"' not in resp.headers.get('Link',''):
                    return data
        raise ValueError('pagination limit')
    tl = pages(f'issues/{number}/timeline')
    apps = [x for x in tl if x['event']=='reviewed' and x['state']=='approved']
    if len(apps)!=1:
        raise ValueError('approval count changed')
    kinds = ('auto_merge_enabled','auto_merge_disabled','added_to_merge_queue',
             'removed_from_merge_queue','merged','review_dismissed','head_ref_force_pushed')
    events,changes = [],[]
    for x in tl:
        if x['event'] not in kinds:
            continue
        a = x.get('actor') or {}
        events.append([x['event'],x['created_at'],x.get('commit_id'),a.get('type','Unknown'),
                       a.get('id')==author_id,a.get('id')==apps[0]['user']['id']])
        if x['event']=='review_dismissed':
            info = x['dismissed_review']
            rev, = (y for y in tl if y['event']=='reviewed' and y['id']==info['review_id'])
            changes.append([x['created_at'],info['state'],rev['submitted_at'],rev['commit_id'],
                            info.get('dismissal_commit_id')])
    actions = pages('actions/runs?event=pull_request&head_sha='+head,'workflow_runs')
    runs = [[x['id'],x['created_at'],x['head_sha'],x['event'],
             any(z['number']==number for z in x['pull_requests'])] for x in actions]
    return dict(n=number,events=events,approved_matches=apps[0]['commit_id']==head,
                dismissals=changes,runs=runs)


def check_one(number):
    expected = json.loads((BASE/'events.json').read_text(encoding='utf-8'))['rows']
    record, = (v for v in expected if v['n']==number)
    current = metadata(number)
    if current[1:7]!=[record['branch'],True,record['merged'],record['head'],
                      record['merge'],record['created']]:
        raise ValueError('PR changed')
    if review_rows(number,current[7])!=record['reviews']:
        raise ValueError('review history changed')
    timeline = json.loads((BASE/'timeline.json').read_text(encoding='utf-8'))['rows']
    projected, = (r for r in timeline if r['n']==number)
    if fetch_related(number,current[4],current[7])!=projected:
        raise ValueError('timeline or runs changed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Read public metadata without credentials')
    parser.add_argument('--check',type=int,required=True,choices=ALL)
    check_one(parser.parse_args().check)
    print('matched')
