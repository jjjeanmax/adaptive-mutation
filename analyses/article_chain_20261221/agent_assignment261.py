"""Paired, metadata-only check of public comment references in AgentLogs.

Preselection before checking public comments. Only the earliest eligible
sessions of two different tasks per project. Choose twelve projects by the
salted hash of their project key, with no replacements for missing comments.
Aggregate output only. No account, text, branch, issue body or outcome fields.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
import unittest
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

import agent_events260 as source


HERE = Path(__file__).resolve().parent
LIMIT = 12
OUTPUT = HERE / 'agent_assignment261.json'


def load():
    deps = HERE.parents[1] / '.venv' / 'arena254' / 'deps'
    if deps.is_dir():
        sys.path.append(str(deps))
    import polars as pl
    import pyarrow.parquet as pq
    from agent_run_evidence import audit
    source.require(audit.REVISION == source.REVISION)
    for path, pin in audit.SCHEMAS.items():
        with audit.fetch(path, pin) as stream:
            if path.endswith('/agent_session.md'):
                source.require(b'event_identifiers' in stream.read())

    def projected(item):
        path, pin = item
        name = path.split('/')[0]
        fields = list(source.COLUMNS[name])
        if name == 'agent_tasks':
            # Only the public project locator is needed to address the
            # canonical metadata endpoint. Never export it or infer an actor.
            fields.append('repository.full_name')
        with audit.fetch(path, pin) as stream:
            frame = pq.ParquetFile(stream).read(columns=fields)
            if name == 'agent_sessions':
                source.require(frame.schema.field('event').type.num_fields == 2)
            return name, pl.from_arrow(frame)

    tables = {name: [] for name in source.COLUMNS}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for name, frame in pool.map(projected, audit.FILES.items()):
            tables[name].append(frame)
    tasks, sessions, runs = (pl.concat(tables[name]) for name in source.COLUMNS)
    for table in (tasks, sessions, runs):
        source.require(not table['id'].null_count() and table['id'].n_unique() == table.height)
    c = pl.col
    links = tasks.select(
        c('id').alias('tid'), c('created_at').dt.epoch('ms').alias('assigned'), 'sessions',
        c('repository').struct.field('full_name').str.to_lowercase().alias('project'),
    ).explode('sessions', empty_as_null=True).select(
        'tid', 'assigned', 'project', c('sessions').struct.field('id').alias('sid'),
        c('sessions').struct.field('session_index').alias('pos')
    ).drop_nulls(['sid', 'pos'])
    source.require(links['sid'].n_unique() == links.height == sessions.height)
    source.require(links.select('tid', 'pos').n_unique() == links.height)
    sessions = sessions.select(
        c('id').alias('sid'), c('task').struct.field('id').alias('tid'),
        c('session_index').alias('pos'), c('workflow_run').struct.field('id').alias('rid'),
        c('created_at').dt.epoch('ms').alias('opened'),
        c('event').struct.field('type').alias('kind'), c('event').struct.field('ids').alias('ids')
    ).join(links, on=['sid', 'tid', 'pos'], validate='1:1')
    source.require(sessions.height == links.height)
    runs = runs.select(c('id').alias('rid'), c('run_started_at').dt.epoch('ms').alias('cut'))
    joined = sessions.join(runs, on='rid', how='left', validate='m:1')
    matched = joined.drop_nulls(['cut'])
    source.require(matched['rid'].n_unique() == matched.height == runs.height)
    return joined.filter(c('kind') == source.COMMENT, c('ids').list.len() == 1).select(
        'project', 'tid', 'pos', 'assigned', 'opened', c('ids').list.first().alias('event'), 'cut')


def select(rows):
    """Fixed sample, no outcomes. One launch per task and two tasks per project."""
    starts = defaultdict(list)
    tasks = defaultdict(list)
    for r in rows:
        if r['event'] and r['event'].strip():
            starts[r['tid'], r['event']].append(r['opened'])
            tasks[r['project'], r['event']].append((r['tid'], r['assigned'], r['opened']))
    counts = Counter()
    projects = defaultdict(dict)
    for r in rows:
        cut, project, eid = r['cut'], r['project'], r['event']
        if not eid or cut is None or max(r['assigned'], r['opened']) >= cut:
            continue
        if sum(t < cut for t in starts[r['tid'], eid]) != 1:
            continue
        counts['single_in_task'] += 1
        if not project or not re.fullmatch(r'[a-z0-9][a-z0-9-]*/[a-z0-9_.-]+', project):
            continue
        if project.split('/')[1] in ('.', '..') or not re.fullmatch('[1-9][0-9]{0,19}', eid):
            continue
        counts['addressable'] += 1
        if any(t != r['tid'] and max(start, opened) < cut for t, start, opened in tasks[project, eid]):
            counts['shared_with_another_task'] += 1
            continue
        pool = projects[project]
        old = pool.get(r['tid'])
        if old is None or (cut, eid) < (old['cut'], old['event']):
            pool[r['tid']] = r
    available = [p for p, tasks in projects.items() if len(tasks) >= 2]
    counts['paired_projects'] = len(available)
    order = sorted(available, key=lambda p: sha256(('assignment261-v1/' + p).encode()).digest())
    sample = [sorted(projects[p].values(), key=lambda r: (r['cut'], r['event']))[:2]
              for p in order[:LIMIT]]
    counts['pairs'] = len(sample)
    return sample, counts


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


# Select only the five top-level fields. Skip arbitrary quoted values and nested
# objects, including author data. Never decode a body or follow a response URL.
TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s"{}\[\]:,]+')
ALLOW = {b'"id"', b'"created_at"', b'"updated_at"', b'"issue_url"', b'"author_association"'}


def metadata(raw):
    depth, field, key = 0, None, False
    out = {}
    for m in TOKEN.finditer(raw):
        token = m[0]
        if token in (b'{', b'['):
            depth += 1
            if depth == 1:
                key = True
        elif token in (b'}', b']'):
            depth -= 1
        elif depth == 1:
            if token == b',':
                field, key = None, True
            elif key:
                field = token if token in ALLOW else None
                key = False
            elif field is not None and token != b':':
                source.require(field not in out)
                out[field] = json.loads(token)
                field = None
    source.require(depth == 0 and out.keys() == ALLOW)
    return {json.loads(k): v for k, v in out.items()}


def fetch(sample):
    """At most one anonymous GET per sampled event. Stop on access limits."""
    opener = build_opener(NoRedirect())
    blocked = False
    for pair in sample:
        results = []
        for row in pair:
            if blocked:
                results.append(('not_attempted_after_limit', None))
                continue
            time.sleep(1)
            url = 'https://api.github.com/repos/{project}/issues/comments/{event}'.format(**row)
            try:
                req = Request(url, headers={'Accept': 'application/vnd.github+json',
                                            'User-Agent': 'agent-assignment-metadata-study'})
                with opener.open(req, timeout=15) as response:
                    blocked = response.headers.get('X-RateLimit-Remaining') == '0'
                    source.require(response.status == 200 and response.url == url)
                    value = metadata(response.read(2_000_000))
            except HTTPError as exc:
                blocked = exc.code in (401, 403, 429) or exc.headers.get('X-RateLimit-Remaining') == '0'
                results.append(('http_' + str(exc.code), None))
                exc.close()
            except (OSError, ValueError):
                results.append(('unverified', None))
            else:
                results.append(('metadata', value))
        yield results


def check(row, doc):
    if doc is None or str(doc['id']) != row['event']:
        return None
    prefix = 'https://api.github.com/repos/' + row['project'] + '/issues/'
    issue = doc['issue_url'].lower()
    if not issue.startswith(prefix) or not re.fullmatch('[1-9][0-9]*', issue[len(prefix):]):
        return None
    created = datetime.strptime(doc['created_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    upper = 1000 * (int(created.timestamp()) + 1)
    return (issue, upper, doc['author_association'] == 'OWNER', doc['created_at'] == doc['updated_at'])


def summarize(sample, counts, results):
    status, timing, paired = Counter(), Counter(), Counter()
    for pair, replies in zip(sample, results, strict=True):
        source.require(len(pair) == len(replies) == 2)
        pair_valid, references = [], []
        for row, (state, doc) in zip(pair, replies):
            status[state] += 1
            timing['task_before_session'] += row['assigned'] < row['opened']
            timing['task_at_session'] += row['assigned'] == row['opened']
            timing['task_after_session'] += row['assigned'] > row['opened']
            timing['session_before_run_by_at_least_second'] += row['opened'] + 1000 <= row['cut']
            observation = check(row, doc)
            if observation is None:
                continue
            issue, upper, owner, stable = observation
            references.append((issue, upper, owner, stable))
            timing['verified_reference'] += 1
            timing['owner_role'] += owner
            timing['unchanged'] += stable
            timing['before_task'] += upper <= row['assigned']
            timing['before_session'] += upper <= row['opened']
            timing['before_run'] += upper <= row['cut']
            valid = owner and stable and upper <= min(row['opened'], row['cut'])
            timing['owner_unchanged_before_session_and_run'] += valid
            timing['owner_unchanged_before_task_session_and_run'] += (
                valid and upper <= row['assigned'] <= row['opened'])
            pair_valid.append(valid)
        paired['both_verified'] += len(references) == 2
        if len(references) == 2:
            same = references[0][0] == references[1][0]
            paired['same_discussion'] += same
            paired['same_event'] += pair[0]['event'] == pair[1]['event']
            paired['both_owner_unchanged_before_session_and_run'] += all(pair_valid)
            paired['both_owner_and_different_discussions'] += all(pair_valid) and not same
            _, upper, owner, stable = references[0]
            paired['earlier_other_task_comment_also_passes_later_time'] += (
                owner and stable and upper <= min(pair[1]['opened'], pair[1]['cut']))
            # Descriptive negative control. Substitution changes the event
            # reference and would be detected by matching the full pointer.
            for i, (_, other_upper, _, _) in enumerate(reversed(references)):
                row = pair[i]
                time_only = other_upper <= min(row['assigned'], row['opened'], row['cut'])
                paired['other_comment_also_before_task_session_run'] += time_only
                paired['other_comment_also_before_task_session_run_both_owner'] += (
                    time_only and all(pair_valid))
    source.require(sum(status.values()) == 2 * len(sample))
    return dict(revision=source.REVISION, sample=dict(counts), access=dict(status),
                timing=dict(timing), pairs=dict(paired), observer_arrival_known=False,
                semantic_instruction_verified=False, independently_labelled_phases=None)


class MetadataTests(unittest.TestCase):
    @staticmethod
    def row(tid, event, opened=3000, cut=5000, assigned=2000):
        return dict(project='group/project', tid=tid, event=event, opened=opened,
                    cut=cut, assigned=assigned)

    @staticmethod
    def doc(event, issue='1'):
        return dict(id=int(event), issue_url='https://api.github.com/repos/group/project/issues/'+issue,
                    created_at='1970-01-01T00:00:01Z', updated_at='1970-01-01T00:00:01Z',
                    author_association='OWNER')

    def test_skip_nested_fields_and_text(self):
        doc = self.doc('42')
        raw = json.dumps(dict(doc, nested=[dict(id=13, author_association='other')],
                              ignored='}, "id": 13')).encode()
        self.assertEqual(metadata(raw), doc)

    def test_earliest_tasks_and_shared_pointer(self):
        rows = [self.row(1, '1'), self.row(1, '2', cut=5100), self.row(2, '3'),
                self.row(3, '4'), self.row(4, '4')]
        sample, counts = select(rows)
        self.assertEqual(counts['shared_with_another_task'], 2)
        self.assertEqual(sample[0], [rows[0], rows[2]])
        self.assertEqual(select(list(reversed(rows)))[0], sample)

    def test_later_repeat_does_not_invalidate_an_early_reference(self):
        rows = [self.row(1, '1'), self.row(1, '1', opened=5000, cut=5500),
                self.row(2, '2'), self.row(3, '3', opened=5000)]
        sample, counts = select(rows)
        self.assertEqual(counts['single_in_task'], 2)
        self.assertEqual(sample[0], [rows[0], rows[2]])
        rows.append(self.row(5, '1', opened=6000, cut=6500))
        self.assertEqual(select(rows)[0], sample)

    def test_metadata_does_not_confirm_assignment_or_arrival(self):
        sample, counts = select([self.row(1, '1'), self.row(2, '2')])
        replies = [[('metadata', self.doc('1')), ('metadata', self.doc('2','2'))]]
        result = summarize(sample, counts, replies)
        self.assertEqual(result['timing']['owner_unchanged_before_task_session_and_run'], 2)
        self.assertEqual(result['pairs']['both_owner_and_different_discussions'], 1)
        self.assertEqual(result['pairs']['other_comment_also_before_task_session_run_both_owner'], 2)
        self.assertFalse(result['semantic_instruction_verified'] or result['observer_arrival_known'])
        self.assertNotIn('group/project', json.dumps(result))

    def test_no_credit_for_edit_uncertain_order_or_other_id(self):
        self.assertIsNone(check(self.row(1, '1'), self.doc('2')))
        sample, counts = select([self.row(1, '1', opened=1999), self.row(2, '2')])
        changed = dict(self.doc('2'), updated_at='1970-01-01T00:00:03Z')
        replies = [[('metadata', self.doc('1')), ('metadata', changed)]]
        result = summarize(sample, counts, replies)
        self.assertEqual(result['timing']['owner_unchanged_before_session_and_run'], 0)
        self.assertEqual(result['timing']['before_session'], 1)

    def test_missing_metadata_retains_pairs(self):
        sample, counts = select([self.row(1, '1'), self.row(2, '2')])
        result = summarize(sample, counts, [[('http_404', None), ('unverified', None)]])
        self.assertEqual(result['sample']['pairs'], 1)
        self.assertEqual(result['pairs']['both_verified'], 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    sample, counts = select(load().to_dicts())
    source.require(counts['single_in_task'] == 42382 and len(sample) == LIMIT)
    outcome = summarize(sample, counts, fetch(sample))
    rendered = json.dumps(outcome, sort_keys=True, indent=2)
    print(rendered)
    if args.write:
        OUTPUT.write_text(rendered+'\n', encoding='utf8')
