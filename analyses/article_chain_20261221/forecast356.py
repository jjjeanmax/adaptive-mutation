"""Replay selected public metadata, without retaining code, review bodies or logs."""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'))
from workflow_phase_review.task_revision_check import Review, attested

REPO = 'thurlow-research/HumanOversightSystem'
GROUPS = {'held': (753, 755, 760), 'seen': (773, 812), 'examples': (802, 815, 816, 817)}


def stamp(s):
    return int(datetime.strptime(s, '%Y-%m-%dT%H:%M:%S%z').timestamp())


def get(suffix):
    url = 'https://api.github.com/repos/' + REPO + '/pulls/' + suffix
    with urlopen(Request(url, headers={'Accept': 'application/vnd.github+json',
                                       'User-Agent': 'Lab02-research'}), timeout=25) as f:
        if f.geturl() != url or 'rel="next"' in f.headers.get('Link', ''):
            raise ValueError('incomplete or redirected metadata')
        return json.load(f)


def fetch(n):
    p = get(str(n))
    if p['number'] != n or not p['merged'] or p['base']['repo']['full_name'] != REPO:
        raise ValueError('inconsistent pull request')
    t = stamp(p['merged_at'])
    # Do not keep text / patches / post-event reviews.
    rows = get(str(n) + '/reviews?per_page=100')
    decisions = []
    for r in rows:
        if not r.get('submitted_at') or stamp(r['submitted_at']) > t:
            continue
        decisions.append(Review(str(r['user']['id']), r['commit_id'], r['state'],
                                stamp(r['submitted_at']), r['user']['type'] == 'User' and
                                r['author_association'] in ('OWNER', 'MEMBER', 'COLLABORATOR')))
    return (p['head']['sha'], str(p['user']['id']), str(p['merged_by']['id']), t,
            sorted(decisions, key=lambda x: (x.submitted, x.reviewer, x.state, str(x.revision))))


def predict(record):
    revision, author, executor, start, rows = record
    prior = [r for r in rows if r.state == 'APPROVED' and r.submitted < start]
    def delayed(d):
        # What the receiver could see with constant delay, without future votes.
        return attested(revision, author, executor, start,
                        [r for r in rows if r.submitted + d < start])
    result = dict(always=False, any=bool(prior),
                  person=any(r.eligible and r.reviewer not in (author, executor) for r in prior),
                  version=attested(*record), lag60=delayed(60), lag900=delayed(900),
                  foreign=attested('unseen', author, executor, start, rows),
                  missing=attested(revision, author, executor, start, ()))
    return {k:int(v) for k,v in result.items()}


def main():
    public = {}
    records = {}
    for group, numbers in GROUPS.items():
        for number in numbers:
            r = records[number] = fetch(number)
            public[number] = dict(group=group, **predict(r))
    digest = sha256(json.dumps(records, default=vars, sort_keys=True,
                                separators=(',', ':')).encode()).hexdigest()
    stats = dict(input_sha256=digest, distinct_mergers=len({r[2] for r in records.values()}),
                 decisions=public)
    print(json.dumps(stats, indent=2))


if __name__ == '__main__':
    main()
