"""Compare the version actually reviewed to the final PR head. Discard texts and authors."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request
from check300e import HERE, check, study

DEST = HERE/'revision300e.json'


def utc(t):
    return int(datetime.fromisoformat(t.replace('Z','+00:00')).timestamp())


def get(path):
    with urllib.request.urlopen('https://api.github.com/repos/'+path,timeout=18) as r:
        if r.headers.get('Link') and 'rel="next"' in r.headers['Link']:
            raise ValueError('incomplete page')
        return json.load(r)


def compare(url, rec):
    match = re.fullmatch(r'https://github.com/([a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+)/pull/(\d+)',url)
    check(match is not None)
    path = match[1]+'/pulls/'+match[2]
    base = dict(group=rec['group'][0],expected=len(rec['approved']))
    try:
        p = get(path)
        if not p['merged_at'] or utc(p['merged_at'])!=rec['merged']:
            return dict(base,status='merge_changed')
        if p['head']['sha']!=rec['head']:
            return dict(base,status='head_changed')
        if not rec['approved']:
            return dict(base,status='absent_in_archive')
        current = get(path+'/reviews?per_page=100')
        reviews = [r for r in current if r.get('submitted_at') and r.get('user')
                   and p.get('user') and r['user']['id']!=p['user']['id']
                   and r['state']=='APPROVED'
                   and utc(p['created_at']) < utc(r['submitted_at']) < rec['merged']]
        if sorted(utc(r['submitted_at']) for r in reviews)!=rec['approved']:
            return dict(base,status='review_changed')
        if any(not r.get('commit_id') for r in reviews):
            return dict(base,status='missing_version')
        agree = sum(r['commit_id']==rec['head'] for r in reviews)
        return dict(base,status='matched' if agree else 'only_other_revision',agree=agree,
                    distinct=len({r['commit_id'] for r in reviews}))
    except urllib.error.HTTPError as ex:
        return dict(base,status='http_'+str(ex.code))
    except (OSError,ValueError,TypeError,KeyError) as ex:
        return dict(base,status=type(ex).__name__)


def tally(data):
    sums = {}
    for g in ('open','systematic'):
        rows = [r for r in data if r['group']==g]
        sums[g] = Counter(r['status'] for r in rows)
        sums[g]['archive_approved'] = sum(bool(r['expected']) for r in rows)
        sums[g]['total'] = len(rows)
    return sums


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect']))
    if sys.argv[1:]:
        sys.path.insert(0,str(HERE.parents[1]/'.venv/arena254/deps'))
        import agent_sources300e as src
        counts,selection = study(*src.rows())
        check(len(selection)==31 and not DEST.exists())
        data = []
        for url,record in selection.items():
            data.append(compare(url,record))
            time.sleep(.25)
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(rows=data,counts=tally(data),release=src.REVISION),f,
                      sort_keys=True,indent=2)
            f.write('\n')
    doc = json.loads(DEST.read_bytes())
    check(doc['counts']==tally(doc['rows']))
    print(doc['counts'])
