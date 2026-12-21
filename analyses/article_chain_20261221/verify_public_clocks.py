"""Only released metadata. Never fetch workflow contents, commands or attached logs."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import urlopen


HERE = Path(__file__).parent
OBS = HERE / 'public_clocks.json'
SHA = '379b0a29bcc95164249f38ad7d772a37a8ff9533'
RUN = 45238461833
BASE = 'https://api.github.com/repos/hexpm/hexpm/'
INDICES = [
    ('MLSecOpsHub/agentic-attack-index', 'f33d7429e15f6e2aeca1f35304ea138251e284ed',
     'd43cd0fe6e95de9afcf85eb8a10f7ec693adec61304c3cde5699d6a3e7604929'),
    ('Continuum-AI-Corp/Orca-AI-Incident-Archive', 'ccbf1c4d3d445823d338096668b1007dbe6b7eb4',
     '99b661245392b084447218dad98e9ca2331ccf393dd42eaee876a6c735dd3382'),
]
# UTC, 23 November 2026. These are aggregate facts from the owner, not estimator features.
OWNER = dict(first='18:16:00', manual='18:21:40', manual_duration_s=76,
             response='18:23:55', visible='18:27:28', last='18:29:33', denied='18:33:48',
             server_requests=69, match_tolerance_s=48)
REPORTS = ['https://hex.pm/blog/security-incident-on-hexpm',
           'https://hex.pm/blog/security-incident-follow-up']


def check(ok, text):
    if not ok:
        raise ValueError(text)


def get(url, pin=None):
    with urlopen(url, timeout=30) as f:
        raw = f.read(6_000_001)
    check(len(raw) <= 6_000_000 and (not pin or hashlib.sha256(raw).hexdigest() == pin), 'source changed')
    return json.loads(raw)


def names(tree):
    if isinstance(tree, dict):
        for k, v in tree.items():
            yield k
            yield from names(v)
    elif isinstance(tree, list):
        for v in tree:
            yield from names(v)


def census():
    result = []
    for idx, (repo, rev, pin) in enumerate(INDICES):
        data = get(f'https://raw.githubusercontent.com/{repo}/{rev}/dist/incidents.json', pin)
        records = data if idx == 0 else data['incidents']
        check(len({r['id'] for r in records}) == len(records), 'nonunique record')
        if idx == 0:
            kept = [r for r in records if r['status']=='confirmed' and r['confidence']=='primary'
                    and r['autonomy_level'] in ('fully-autonomous', 'supervised-autonomous')]
            distribution = Counter(r['autonomy_level'] for r in kept)
        else:
            kept = [r for r in records if r['kind']=='incident' and r['confidence']=='A'
                    and r['real_harm'] is True and not r['disputed'] and r['ai_involvement']=='confirmed']
            distribution = Counter(r['date_precision'] for r in kept)
            matched = [r for r in kept if set(REPORTS) <= {s['url'] for s in r['sources']}]
            check(len(matched)==1, 'source linkage changed')
        result.append(dict(repo=repo, revision=rev, digest=pin, records=len(records),
                           selected=len(kept), counts=distribution, fields=sorted(set(names(records)))))
    return result


def utc(t):
    if len(t) == 8:
        t = '2026-11-23T' + t + 'Z'
    check(t.startswith('2026-11-23T') and t.endswith('Z'), 'unexpected date or precision')
    d = datetime.strptime(t,'%Y-%m-%dT%H:%M:%SZ')
    return d.hour*3600 + d.minute*60 + d.second


def live():
    jobs = get(BASE + f'actions/runs/{RUN}/jobs?per_page=100')
    checks = get(BASE + f'commits/{SHA}/check-runs?per_page=100')
    check(len(jobs['jobs']) == jobs['total_count'] and len(checks['check_runs']) == checks['total_count'],
          'truncated response')
    keys = ('id', 'started_at', 'completed_at', 'conclusion')
    records = []
    for j in sorted(jobs['jobs'], key=lambda x:x['id']):
        check(j['run_id']==RUN and j['head_sha']==SHA and j['run_attempt']==1
              and j['check_run_url'].endswith('/'+str(j['id'])), 'foreign job')
        records.append(dict({k:j[k] for k in keys},
                            steps=[{k:s[k] for k in ('number','started_at','completed_at','conclusion')}
                                   for s in j['steps']]))
    other = [{k:c[k] for k in keys} for c in checks['check_runs'] if c['head_sha']==SHA]
    return dict(catalogs=census(), reports=REPORTS, owner=OWNER, revision=SHA, ci=RUN,
                jobs=records, checks=sorted(other,key=lambda x:x['id']))


def measure(obs):
    check(obs['owner']==OWNER and obs['reports']==REPORTS and obs['revision']==SHA and obs['ci']==RUN,
          'unexpected incident')
    intervals = {}
    checks = {a['id']:a for a in obs['checks']}
    check(len(checks) == len(obs['checks']), 'duplicate check')
    for j in obs['jobs']:
        i = j['id']
        check(i in checks and checks[i] == {k:v for k,v in j.items() if k != 'steps'}
              and j['conclusion']=='success' and i not in intervals, 'unverified or repeated job')
        intervals[i] = utc(j['started_at']), utc(j['completed_at'])
        check(intervals[i][0] < intervals[i][1], 'empty interval')
    check(len(intervals)==6, 'CI roster')
    def active(t):
        return {i for i,(a,b) in intervals.items() if a <= t < b}
    starts = {}
    for job in obs['jobs']:
        for s in job['steps']:
            # Candidate generation never checks the duration, target ownership
            # or final success of the probe step. These are archive clocks only.
            if s['conclusion'] != 'skipped':
                starts.setdefault((s['number'], utc(s['started_at'])), set()).add(job['id'])
    counts = Counter()
    signatures = Counter()
    seen = set()
    for j in obs['jobs']:
        for step in j['steps']:
            key = (j['id'],step['number'])
            check(key not in seen,'duplicate observation')
            seen.add(key)
            counts['listed'] += 1
            if step['conclusion']=='skipped':
                counts['skipped'] += 1
                continue
            check(step['conclusion']=='success','unknown status')
            a, b = utc(step['started_at']), utc(step['completed_at'])
            check(a <= b, 'negative duration')
            if a==b:
                counts['zero_duration'] += 1
                continue
            members = active(a)
            check(j['id'] in members,'actual job unavailable at recorded start')
            counts['positive_duration'] += 1
            counts['unique_by_time' if len(members)==1 else 'ambiguous_by_time'] += 1
            counts['possible_wrong_links'] += len(members)-1
            matching = starts[(step['number'], a)] & members
            check(j['id'] in matching, 'missing registered step')
            signatures[len(matching)] += 1
            counts['wrong_links_matching_number_and_start'] += len(matching)-1
            counts['resolvable_with_number_and_start'] += len(matching) == 1
            # Drop primary task identity, then let each active neighbour claim
            # this event. The cross-reference is a consistency check only.
            ref = checks[j['id']]['id']
            counts['original_ref_accepted'] += ref == j['id']
            counts['wrong_ref_accepted'] += sum(ref == claimant for claimant in members if claimant != j['id'])
    t = {k:utc(v) for k,v in OWNER.items() if isinstance(v,str)}
    first, last = t['first'], t['last']
    return dict(seconds=dict(request_span=last-first, response_after_first=t['response']-first,
                             manual_end_before_response=t['response']-t['manual']-OWNER['manual_duration_s'],
                             first_response_to_visible=t['visible']-t['response'],
                             visible_to_last=last-t['visible'], last_to_denied=t['denied']-last),
                steps=dict(counts), matching_start_histogram={str(k):v for k,v in sorted(signatures.items())},
                jobs_wholly_inside=sum(first<=a<b<=last for a,b in intervals.values()),
                ci_overlap_seconds=min(b for _,b in intervals.values())-max(a for a,_ in intervals.values()),
                jobs_at_visibility=len(active(t['visible'])))


if __name__ == '__main__':
    args = sys.argv[1:]
    check(args in ([],['--fetch'],['--refresh-check']), 'unexpected arguments')
    if args == ['--fetch']:
        data = live()
        with OBS.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(dict(inputs=data, result=measure(data)), f, ensure_ascii=False, indent=2)
            f.write('\n')
    archive = json.loads(OBS.read_bytes())
    if args == ['--refresh-check']:
        check(archive['inputs']==live(), 'source drift')
    actual = measure(archive['inputs'])
    check(archive['result']==actual, 'result drift')
    print(actual)
