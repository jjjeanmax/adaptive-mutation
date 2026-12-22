"""Fetch public review metadata, not content. No account or credentials needed."""
import json
from time import sleep
from urllib.request import urlopen

from prefix import HERE, load, require

REPO = 'Daxiongmao87/troubadour'


def public(n):
    url = f'https://api.github.com/repos/{REPO}/pulls/{n}/reviews?per_page=100'
    rows = []
    page = 1
    while True:
        with urlopen(url+f'&page={page}',timeout=30) as f:
            batch = json.load(f)
            rows.extend(batch)
            remaining = f.headers.get('x-ratelimit-remaining')
            more = 'rel="next"' in f.headers.get('Link','')
            print(n,page,len(batch),remaining,f.headers.get('x-ratelimit-reset'),flush=True)
        if not more:
            break
        require(len(batch)>0,'empty page')
        page += 1
        sleep(0.7)
    require(len({v['id'] for v in rows})==len(rows),'duplicated page')
    return [[v['submitted_at'],v['state'],v['commit_id'],str(v['id'])] for v in rows
            if v['user'] and v['user']['login']=='review-o-tron[bot]']


def fetch():
    path = HERE/'reviewed.jsonl'
    existing = {v['pr']:v for v in (json.loads(l) for l in path.read_bytes().splitlines())} if path.exists() else {}
    for r in load()[:40]:
        n = r['pr']
        if n in existing:
            continue
        reviews = public(n)
        d = dict(pr=n,reviews=reviews)
        with path.open('a',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(d,separators=(',',':'))+'\n')
        sleep(0.7)


if __name__=='__main__':
    fetch()
