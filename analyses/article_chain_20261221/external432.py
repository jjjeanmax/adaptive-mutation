"""Independent approval, queue receipt and reviewed outcome in a public audit.

Only aggregate counts and second-resolution time differences are emitted.
The remote data and text files are parsed in memory, never executed or saved.
"""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen

REVISION = "8f5a19f9afa496c7531b1ab87fffb5cebb2e1691"
ARCHIVE = f"https://raw.githubusercontent.com/NixOS/ghsa-67f2-674w-6g63-audit/{REVISION}/"
API = "https://api.github.com/repos/NixOS/nixpkgs/"
HASHES = {
    "axioms.ts": "5c4944100dff99826d4907af9e9f45e239f1b0d2545375016e3c50967973a5c6",
    "facts.json": "4730340bfd8077b8575c653c0e068aced96d9863e09b643989deb1fc9c4456e1",
}
TARGET = Path(__file__).with_suffix(".json")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(url, limit):
    with urlopen(Request(url, headers={"User-Agent": "Lab02-public-record-validation"}), timeout=70) as r:
        data = r.read(limit+1)
        check(len(data) <= limit and 'rel="next"' not in r.headers.get('Link', ''), 'partial data')
    return data


def pinned(name):
    data = fetch(ARCHIVE+name, 43_000_000)
    check(hashlib.sha256(data).hexdigest() == HASHES[name], 'archive changed')
    return data


def actor(row):
    return (row or {}).get('id')


def approvals(row):
    return [v for v in row['latestOpinionatedReviews']['nodes'] if v['state']=='APPROVED']


def same(row):
    return [v for v in approvals(row) if (v.get('commit') or {}).get('oid') == row['headRefOid']]


def summary(rows):
    def separate(row):
        return bool(actor(row['author'])) and any(
            actor(v['author']) not in {None,actor(row['author']),actor(row['mergedBy'])}
            for v in same(row))
    return dict(n=len(rows), any_approval=sum(bool(approvals(row)) for row in rows),
                head_approval=sum(bool(same(row)) for row in rows),
                distinct_from_author_and_merger=sum(separate(row) for row in rows))


def one(events, tag):
    check(len(events)==1, tag)
    return events[0]


def when(row):
    return datetime.fromisoformat((row.get('submitted_at') or row['created_at']).replace("Z","+00:00"))


def seconds(a,b):
    return int((when(b)-when(a)).total_seconds())


def timeline(row):
    number = row['number']
    p = json.loads(fetch(f'{API}pulls/{number}', 2_000_000))
    records = json.loads(fetch(f'{API}issues/{number}/timeline?per_page=100', 4_000_000))
    check(p['number']==number and p['merged'] and p['head']['sha']==row['headRefOid']
          and p['merge_commit_sha']==row['mergeCommit']['oid']
          and p['merged_by']['node_id']==row['mergedBy']['id'], 'outcome differs from audit')
    bot = actor(p['merged_by'])
    def events(name):
        return [r for r in records if r['event']==name]
    merged = one(events('merged'),'ambiguous merge')
    check(merged['created_at']==p['merged_at'] and actor(merged['actor'])==bot
          and merged['commit_id']==p['merge_commit_sha'], 'merge identity')
    queued = one(events('added_to_merge_queue'),'queue entry')
    removed = one(events('removed_from_merge_queue'),'queue exit')
    check(actor(queued['actor'])==bot and queued.get('commit_id') is None, 'queue binding')
    order = one([c for c in events('commented')
                 if c['body'].strip()=='@NixOS/nixpkgs-merge-bot merge'],'explicit command')
    reply = one([c for c in events('commented') if actor(c['user'])==bot
                 and '@'+order['user']['login']+' wants to merge this PR.' in c['body']
                 and when(order)<when(c)<when(merged)],'acknowledgment')
    accepted = sorted([r for r in events('reviewed') if r['state'].lower()=='approved'
                       and when(r)<when(order)],key=when)
    check(accepted and all(c['updated_at']==(c.get('submitted_at') or c['created_at'])
                           for c in [order,reply,*accepted]),'edited witness')
    check(when(order)<when(queued)<when(merged) and when(order)<when(removed),'order')
    changed = [r for r in events('head_ref_force_pushed')
               if when(accepted[-1])<when(r)<when(order)]
    check(not changed or all(r['commit_id']!=accepted[-1]['commit_id'] for r in changed),
          'unexpected revision event')
    return dict(approvals_before_request=len(accepted),
                same_revision_as_merged_head=sum(r['commit_id']==p['head']['sha'] for r in accepted),
                other_than_requester=sum(actor(r['user'])!=actor(order['user']) for r in accepted
                                         if r['commit_id']==p['head']['sha']),
                last_reviewer_requested=actor(accepted[-1]['user'])==actor(order['user']),
                prior_explicit_revision_change=len(changed),
                revision_change_to_order_s=seconds(changed[-1],order) if changed else None,
                last_approval_to_order_s=seconds(accepted[-1],order),
                order_to_entry_s=seconds(order,queued), entry_to_comment_s=seconds(queued,reply),
                entry_to_merge_s=seconds(queued,merged), exit_to_merge_s=seconds(removed,merged))


def calculate(archive_only=False):
    # Parse only data literals in the two manual review lists. No TypeScript execution.
    source = pinned('axioms.ts').decode('utf-8')
    reviewed = source.split('manuallyAuditedNixpkgsPullRequestURLs:')[1].split(
        'manuallyAuditedNixpkgsRefActivityPullRequestURLs:')[0]
    urls = list(map(int,re.findall(r'"https://github\.com/NixOS/nixpkgs/pull/(\d+)"',reviewed)))
    merges = re.findall(r'"([0-9a-f]{40})"',source.split('manuallyAuditedMergeCommits:')[1].split(']);')[0])
    check(len(urls)==len(set(urls))==190 and len(merges)==1,'manual records')
    facts = json.loads(pinned('facts.json'))
    repo = one([r['id'] for r in facts['affectedRepositories'].values()
                if r['name']=='nixpkgs'],'repository')
    rows = [r for r in facts['riskyPullRequests'].values() if r['baseRepository']['id']==repo]
    check(len(rows)==len(set(r['number'] for r in rows)),'duplicate pull request')
    manual = [r for r in rows if r['number'] in urls]
    check(all(r['state']=='MERGED' for r in manual),'manual result')
    bot = [r for r in rows if actor(r['mergedBy'])==actor(facts['nixpkgsCIActor'])]
    direct = [r for r in bot if r['number'] in urls or r['mergeCommit']['oid'] in merges]
    boundary = [r for r in bot if approvals(r) and not same(r)]
    check(len(direct)==3 and len(boundary)==1 and not set(r['id'] for r in direct).intersection(
          r['id'] for r in boundary),'selection')
    describe = (lambda r: None) if archive_only else timeline
    return dict(revision=REVISION, manual_pr_urls=len(urls), manual_in_archive=summary(manual),
                manual_missing_from_archive=len(urls)-len(manual), bot_in_archive=summary(bot),
                manual_bot_timing={str(r['number']):describe(r) for r in direct},
                other_revision_timing={str(r['number']):describe(r) for r in boundary})


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true',help='compare with saved aggregate')
    parser.add_argument('--archive-only',action='store_true',
                        help='check the two pinned files and selection only, without live API times')
    args = parser.parse_args()
    result = calculate(args.archive_only)
    if args.check:
        saved = json.loads(TARGET.read_bytes())
        if args.archive_only:
            for key in ('manual_bot_timing','other_revision_timing'):
                saved[key] = dict.fromkeys(saved[key])
        check(result==saved,'online evidence has changed')
    print(json.dumps(result,sort_keys=True,indent=2))
