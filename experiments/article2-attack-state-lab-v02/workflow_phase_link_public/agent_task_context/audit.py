"""Audit metadata linking actual GitHub agent tasks to a recorded user instruction."""
import argparse
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen


HERE = Path(__file__).resolve().parent
REV = '39d14cb6239243c5c1324dfc08a06b5cf3def613'
SOC_REV = 'ef20229d046b03c02061c396cd66b711745021ae'
SOURCE = 'https://raw.githubusercontent.com/risenlab/agentlogs/' + REV + '/data/dataset-sample/'
PINS = {
    'agent_tasks': 'b14729282801679764cb4ab62209497aa60c27bf6aaf06798c701aba36f4e5f9',
    'agent_sessions': '863e8cca5968a67c8929b4ca136e32170db27a790e2031bbc1963770499967ba',
    'workflow_runs': 'e86415a62a2194ffa0b92957366f330f5dc50fd250173e202629a047f3475392',
}
SOC_URL = ('https://huggingface.co/datasets/witfoo/precinct6-cybersecurity-100m/resolve/' +
           SOC_REV + '/signals/metadata.json')
COMMENT_URL = 'https://api.github.com/repos/yuletide/node-proj4js-defs/issues/comments/4072389169'
COMMENT = 'pull_request_comment_non_copilot_pull_request'
SECOND = timedelta(seconds=1)
# Separate from the computed scores. Freeze the original projection, including the
# issue metadata, so editing both sides of a mutual link is detected offline.
PROJECTION_SHA256 = '978dfa005c2ee7b5a328a42ed9e8877c150a0036ec43fd5621342d6de2e27b3f'


def verify_projection(data):
    part = {k: data[k] for k in ('agent_tasks', 'agent_sessions', 'workflow_runs', 'owner_instruction')}
    canonical = json.dumps(part, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if sha256(canonical).hexdigest() != PROJECTION_SHA256:
        raise ValueError('reviewed public task projection changed')


def utc(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ValueError('expected a UTC timestamp')
    return datetime.fromisoformat(value)


def ordered(task, session, run, upper):
    """Require the whole published second of the start to fit in the session."""
    if session.get('completed_at') is None:
        return False
    created, opened = utc(task['created_at']), utc(session['created_at'])
    start, end = utc(run['run_started_at']), utc(session['completed_at'])
    return upper < created <= opened <= start and start + SECOND <= end


def read_url(url):
    request = Request(url, headers={'User-Agent': 'task-evidence-research'})
    with urlopen(request, timeout=30) as response:
        return response.read()


def fetch():
    import duckdb  # Required only for reading the three upstream Parquet files on refresh.

    queries = {
        'agent_tasks': 'SELECT id, repository.full_name AS repo, creator.id AS actor, created_at, sessions FROM t',
        'agent_sessions': '''SELECT id, task.id AS task_id, session_index, user.id AS actor, created_at,
            completed_at, event.type AS trigger, event.ids AS trigger_ids, workflow_run.id AS run_id,
            workflow_run.repository.full_name AS run_repo FROM t''',
        'workflow_runs': 'SELECT id, session.id AS session_id, repository.full_name AS repo, run_started_at FROM t',
    }
    projected = {}
    with TemporaryDirectory() as folder, duckdb.connect() as con:
        for name, pin in PINS.items():
            raw = read_url(SOURCE + name + '/part_00000_of_00001.parquet')
            if sha256(raw).hexdigest() != pin:
                raise ValueError(f'changed source bytes: {name}')
            path = Path(folder) / (name + '.parquet')
            path.write_bytes(raw)
            con.read_parquet(str(path)).create_view('t', replace=True)
            out = con.sql(queries[name] + ' ORDER BY id')
            rows = [dict(zip(out.columns, row, strict=True)) for row in out.fetchall()]
            for row in rows:
                for key, value in row.items():
                    if isinstance(value, datetime):
                        row[key] = value.isoformat() + 'Z'
            projected[name] = rows
    comment = json.loads(read_url(COMMENT_URL))
    projected['owner_instruction'] = {
        'id': comment['id'], 'repo': comment['issue_url'].split('/repos/')[1].split('/issues/')[0],
        'actor': comment['user']['id'], 'created_at': comment['created_at'], 'updated_at': comment['updated_at'],
        'author_association': comment['author_association'], 'body_sha256': sha256(comment['body'].encode()).hexdigest(),
    }
    raw = read_url(SOC_URL)
    tables = json.loads(raw)['tables']
    projected['soc'] = {
        'metadata_sha256': sha256(raw).hexdigest(),
        'disposition_by_label': {k: tables[k]['disposition_by_label'] for k in ('signals','incident_signals')},
    }
    return projected


def analyze(data):
    sessions = data['agent_sessions']
    tasks = {r['id']: r for r in data['agent_tasks']}
    runs = {r['id']: r for r in data['workflow_runs']}
    if (len(tasks) != len(data['agent_tasks']) or len({s['id'] for s in sessions}) != len(sessions)
            or len(runs) != len(data['workflow_runs'])):
        raise ValueError('duplicate task, session or run')
    refs = Counter(entry['id'] for task in tasks.values() for entry in task['sessions'])
    run_refs = Counter(s['run_id'] for s in sessions if s['run_id'] is not None)
    session_refs = Counter(r['session_id'] for r in runs.values())
    if any(n > 1 for links in (refs, run_refs, session_refs) for n in links.values()):
        raise ValueError('ambiguous task, session or run reference')
    for task in tasks.values():
        indices = [entry['session_index'] for entry in task['sessions']]
        if any(type(i) is not int or i < 0 for i in indices) or len(indices) != len(set(indices)):
            raise ValueError('invalid session index in task')
    comment = data['owner_instruction']
    # Analytic review of this specific published instruction was fixed when selecting the case.
    # A later edit to the source text invalidates its interpretation or its chronology.
    if comment['body_sha256'] != '0ec919722092b5c3b5979f0be3831ce0670c7d3dcbd13b67402d02f43d6369bc':
        raise ValueError('reviewed public instruction changed')
    linked = joined_runs = prior = chains = 0
    upper = utc(comment['created_at']) + SECOND
    for s in sessions:
        task = tasks.get(s['task_id'])
        if (not task or type(s['session_index']) is not int
                or {'id': s['id'], 'session_index': s['session_index']} not in task['sessions']):
            continue
        linked += 1
        run = runs.get(s['run_id'])
        same_run = (run is not None and type(s['run_id']) is int and s['run_id'] > 0
                    and type(run['id']) is int and run['session_id'] == s['id'] and
                    run['repo'] == s['run_repo'] == task['repo'])
        joined_runs += same_run
        source_matches = (
            s['trigger'] == COMMENT and s['trigger_ids'] == [str(comment['id'])]
            and comment['repo'] == task['repo'] and comment['actor'] == task['actor'] == s['actor']
            and comment['author_association'] == 'OWNER' and comment['created_at'] == comment['updated_at'])
        # GitHub's timestamp has seconds of precision; allow a full second of rounding uncertainty.
        if same_run and source_matches and upper < min(utc(s['created_at']), utc(run['run_started_at'])):
            prior += 1
            chains += ordered(task, s, run, upper)
    automated = {'Unprocessed', 'Disrupted', 'Open', 'Cold Case'}
    analyst = {'Resolved', 'Confirmed', 'Investigating', 'Dismissed', 'False Positive'}
    statuses = {}
    for table, pairs in data['soc']['disposition_by_label'].items():
        totals = {'total_signals': sum(pairs.values()), 'engine_incident_leads': 0,
                  'leads_with_analyst_incident_status': 0, 'leads_with_positive_analyst_incident_status': 0}
        for key, n in pairs.items():
            label, disposition = key.split('|')
            if disposition not in automated | analyst:
                raise ValueError('unrecognized status')
            if label == 'malicious':
                totals['engine_incident_leads'] += n
                totals['leads_with_analyst_incident_status'] += n * (disposition in analyst)
                totals['leads_with_positive_analyst_incident_status'] += n * (
                    disposition in {'Resolved', 'Confirmed', 'Investigating'})
        statuses[table] = totals
    return {'tasks': len(tasks), 'sessions': len(sessions), 'mutual_task_session_links': linked,
            'mutual_session_run_links_in_sample': joined_runs,
            'joined_owner_comment_preceding_session_and_run': prior,
            'owner_instruction_task_session_run_chains': chains,
            'known_task_phase_intervals': 0, 'historical_receipt_delay_ns': None,
            'phase_accuracy': None, 'soc_publisher_aggregates': statuses}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', action='store_true', help='re-read public metadata and the one user instruction')
    parser.add_argument('--record', action='store_true', help='print complete projection and scores')
    args = parser.parse_args()
    saved = HERE / 'result.json'
    data = fetch() if args.refresh else json.loads(saved.read_bytes())['evidence']
    verify_projection(data)
    result = {'evidence': data, 'summary': analyze(data)}
    if not args.record and result != json.loads(saved.read_bytes()):
        raise ValueError('published projection or results changed')
    print(json.dumps(result if args.record else result['summary'], indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
