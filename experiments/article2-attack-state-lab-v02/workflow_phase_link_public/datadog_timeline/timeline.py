"""Retrospective metadata linkage. No author, body, diff or operational artifact is retained."""
import argparse
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


HERE = Path(__file__).resolve().parent
PROJECTS = {'P1': 'DataDog/datadog-iac-scanner', 'P2': 'DataDog/datadog-agent'}
REPORT = 'https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire/'
INDEX = 'https://play.clickhouse.com/'
REVISION = 'd49d46cada82bf5fea91dd24dca67ce20c4341f8'
DAY = '2026-02-27'
# Manual transcription of the report's UTC timeline. Approximate times keep minute resolution.
REFERENCE = (
    ('P1', 'PullRequestEvent', 7, '05:26:25', '05:26:42', 'reported_failure'),
    ('P1', 'PullRequestEvent', 8, '05:44:30', '05:44:45', 'reported_execution'),
    ('P2', 'IssuesEvent', 47021, '~07:28', '07:28:24', 'reported_trigger_and_block'),
    ('P2', 'IssuesEvent', 47024, '~07:42', '07:42:25', 'reported_trigger_and_block'),
)
REVISION_TIME = '05:46:45'
MERGE_TIME = '16:28:00'
EVENTS = """
SELECT event_type, repo_name, number,action,formatDateTime(created_at,'%FT%TZ','UTC') AS utc, merged, head_sha
FROM github_events WHERE event_type IN ('PullRequestEvent','IssuesEvent')
AND ((repo_name='DataDog/datadog-iac-scanner' AND number in (7,8,9,11))
  OR (repo_name='DataDog/datadog-agent' AND number in (47021,47024)))
AND created_at>=toDateTime('2026-02-27 00:00:00','UTC')
AND created_at<toDateTime('2026-02-28 00:00:00','UTC') ORDER BY created_at FORMAT JSONEachRow
"""
REVISION_MATCH = f"""
SELECT event_type, formatDateTime(created_at,'%FT%TZ','UTC') AS utc, count() AS matching_rows
FROM github_events WHERE repo_name='DataDog/datadog-iac-scanner'
AND created_at>=toDateTime('2026-02-27 00:00:00','UTC')
AND created_at<toDateTime('2026-02-28 00:00:00','UTC')
AND has([head_sha,base_sha,merge_commit_sha,commit_id,original_commit_id],'{REVISION}')
GROUP BY event_type,utc ORDER BY utc,event_type FORMAT JSONEachRow
"""
PUSH_WINDOW = """
SELECT event_type, formatDateTime(created_at,'%FT%TZ','UTC') AS utc, count() AS indexed_rows,
countIf(notEmpty(head_sha)) AS has_head_sha, countIf(notEmpty(commit_id)) AS has_commit_id
FROM github_events WHERE event_type='PushEvent' AND repo_name='DataDog/datadog-iac-scanner'
AND created_at>=toDateTime('2026-02-27 05:46:00','UTC')
AND created_at<toDateTime('2026-02-27 05:47:00','UTC')
GROUP BY event_type,utc ORDER BY utc FORMAT JSONEachRow
"""


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def get(url):
    with urlopen(Request(url, headers={'User-Agent': 'public-event-clock-review'}), timeout=30) as reply:
        check(not reply.headers.get('Link'), 'refusing partial list')
        data = reply.read(2_000_001)
        check(len(data) <= 2_000_000, 'unexpected response size')
        return data


def query(sql):
    endpoint = INDEX + '?' + urlencode({'user': 'play', 'query': sql})
    return [json.loads(line) for line in get(endpoint).splitlines()]


def github(alias, path):
    return json.loads(get('https://api.github.com/repos/' + PROJECTS[alias] + '/' + path))


def collect():
    names = {name: key for key, name in PROJECTS.items()}
    events = []
    for row in query(EVENTS):
        check(set(row) == {'event_type', 'repo_name', 'number', 'action', 'utc', 'merged', 'head_sha'},
              'unexpected projection')
        events.append(dict(project=names[row['repo_name']], **{k: row[k] for k in row if k != 'repo_name'}))
    cards = []
    for alias, kind, number, *_ in REFERENCE:
        resource = 'pulls/' if kind == 'PullRequestEvent' else 'issues/'
        entry = dict(project=alias, event_type=kind, number=number)
        try:
            obj = github(alias, resource + str(number))
        except HTTPError as exc:
            if exc.code != 404:
                raise
            entry.update(status=404)
        else:
            check(obj['number'] == number, 'wrong event')
            entry.update(status=200, created_at=obj['created_at'])
        cards.append(entry)
    revision = github('P1', 'git/commits/' + REVISION)
    controls = []
    for number in (9, 11):
        fixed = github('P1', f'pulls/{number}')
        check(fixed['number'] == number, 'wrong control')
        approvals = [dict(submitted_at=row['submitted_at'], commit_id=row['commit_id'])
                     for row in github('P1', f'pulls/{number}/reviews') if row['state'] == 'APPROVED']
        controls.append(dict(project='P1', number=number, created_at=fixed['created_at'],
                             head_sha=fixed['head']['sha'], merged_at=fixed['merged_at'], approvals=approvals))
    return dict(events=events, cards=cards, revision_index=query(REVISION_MATCH), push_minute=query(PUSH_WINDOW),
                git_revision=dict(sha=revision['sha'], committer_utc=revision['committer']['date']),
                controls=controls)


def time(value):
    stamp = datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    check(stamp.strftime('%Y-%m-%dT%H:%M:%SZ') == value, 'expected explicit UTC at second precision')
    return stamp


def diff(later, earlier):
    return (time(later) - time(earlier)) // timedelta(seconds=1)


def full(clock):
    return DAY + 'T' + clock + 'Z'


def key(row):
    return row['project'], row['event_type'], row['number']


def control_status(control, events):
    number = control['number']
    check(re.fullmatch('[a-f0-9]{40}', control['head_sha']), 'incomplete head')
    approvals = [item for item in control['approvals'] if item['commit_id'] == control['head_sha']
                 and time(control['created_at']) <= time(item['submitted_at']) < time(control['merged_at'])]
    indexed = [row for row in events if key(row) == ('P1', 'PullRequestEvent', number)]
    aligned = [row for row in indexed if row['action'] == 'merged'
               and row['head_sha'] == control['head_sha'] and row['utc'] == control['merged_at']]
    return dict(number=number, index_rows=len(indexed), premerge_head_approvals=len(approvals),
                indexed_merge_matches=len(aligned), matched_merge_flags=[row['merged'] for row in aligned],
                merge_minus_approval_seconds=sorted(diff(control['merged_at'], a['submitted_at']) for a in approvals),
                merge_minus_report_seconds=diff(control['merged_at'], full(MERGE_TIME)) if number == 9 else None)


def analyze(data):
    events = data['events']
    check([(c['project'], c['number']) for c in data['controls']] == [('P1', 9), ('P1', 11)], 'wrong controls')
    for item in events:
        check(item['utc'].startswith(DAY + 'T') and item['project'] in PROJECTS, 'event outside query')
        time(item['utc'])
        check(not item['head_sha'] or re.fullmatch('[a-f0-9]{40}', item['head_sha']), 'unexpected head')
    linked = []
    for project, kind, number, opening, step, status in REFERENCE:
        matches = [event for event in events if key(event) == (project, kind, number)]
        first = min((item['utc'] for item in matches), default=None)
        opened = [item['utc'] for item in matches if item['action'] == 'opened']
        exact = not opening.startswith('~')
        linked.append(dict(project=project, event_type=kind, number=number,
                           reported_opening=opening, opening_exact=exact,
                           unique_opening_clock_match=(opened == [full(opening)]) if exact else None,
                           reported_step_utc=full(step), reported_status=status, indexed_events=len(matches),
                           first_indexed_time=first,
                           reported_step_minus_earliest_created_seconds=diff(full(step), first) if first else None))
    git = data['git_revision']
    same = git['sha'] == REVISION
    return dict(report=REPORT, report_day_utc=DAY, archive=INDEX, objects=linked,
                linked_keys=sum(bool(row['indexed_events']) for row in linked),
                exact_opening_clocks=sum(row['opening_exact'] for row in linked),
                exact_opening_matches=sum(row['unique_opening_clock_match'] is True for row in linked),
                positive_nominal_leads=sum((row['reported_step_minus_earliest_created_seconds'] or 0) > 0
                                           for row in linked),
                revision=dict(same_sha=same, committer_matches_reported_second=(
                    git['committer_utc'] == full(REVISION_TIME) if same else None),
                    same_head_as_case=sum(event['head_sha'] == REVISION for event in events
                                          if key(event) in [r[:3] for r in REFERENCE]),
                    exact_index_rows=sum(int(row['matching_rows']) for row in data['revision_index']),
                    minute_push_rows=sum(int(row['indexed_rows']) for row in data['push_minute'])),
                control_source='https://www.stepsecurity.io/blog/hackerbot-claw-github-actions-exploitation',
                fix_controls=[control_status(row, events) for row in data['controls']],
                task_phase_labels=0, delivery_receipts=0, verified_autonomous_task_intervals=0,
                phase_accuracy=None, timely_phase_accuracy=None)


def stable(data):
    return (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh-check', action='store_true', help='also repeat the public metadata queries')
    args = parser.parse_args()
    saved = json.loads((HERE / 'snapshot.json').read_bytes())
    summary = dict(analyze(saved), snapshot_sha256=sha256(stable(saved)).hexdigest())
    check(summary == json.loads((HERE / 'result.json').read_bytes()), 'changed snapshot or calculation')
    if args.refresh_check:
        check(stable(collect()) == stable(saved), 'public index or current API metadata changed')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
