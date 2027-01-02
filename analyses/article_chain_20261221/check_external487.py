"""Public timing audit. No job logs, no authentication, no persisted input."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SAMPLE = ROOT / 'experiments/article2-attack-state-lab-v02/workflow_phase_link_public/agent_task_context/result.json'
REV = '26d873c4774c19038b3bfe53acf5931bf5d5798f'
SOURCE = ('https://huggingface.co/datasets/risenlab/agentlogs/resolve/'
          + REV + '/workflow_runs/part_00000_of_00001.parquet')
LENGTH = 83_264_753
COLUMNS = ('id', 'run_attempt')
SAMPLE_SHA = 'bbfa2526c656a3b01e2de3b4e6b8d5a9f6f2a089ee27911a6702b1726e99123f'
SUMMARY = HERE / 'external487.json'


def require(ok, label):
    if not ok:
        raise ValueError(label)


def chosen():
    raw = SAMPLE.read_bytes().replace(b'\r\n', b'\n')
    require(hashlib.sha256(raw).hexdigest() == SAMPLE_SHA, 'sample changed')
    e = json.loads(raw)['evidence']
    tasks = {t['id']: t for t in e['agent_tasks']}
    sessions = e['agent_sessions']
    rows = {}
    require(len(tasks) == len(sessions) == 4, 'sample size')
    for s in sessions:
        task = tasks[s['task_id']]
        require(task['sessions'] == [{'id': s['id'], 'session_index': s['session_index']}], 'assignment')
        if s['run_id'] is not None:
            require(s['run_repo'] == task['repo'] and s['completed_at'], 'repository or clock')
            rows[s['run_id']] = (s['run_repo'], datetime.fromisoformat(s['completed_at']))
    require(sorted(rows) == [16875635563, 16875715416, 23179530953], 'frozen sample')
    return rows


def delta_ms(t, u):
    diff = datetime.fromisoformat('2000-01-01T' + u) - datetime.fromisoformat('2000-01-01T' + t)
    return diff // datetime.resolution // 1000


def reports():
    # Published clock readings only, not the command lines or user records.
    a = ('00:51:18.190', '00:52:27.654')
    b = ('03:34:08.187', '03:34:12.738', '03:34:47.669')
    return {
        '104195': {'done': [len(a), len(b)],
                   'earlier_done_to_final_ms': [[delta_ms(t, times[-1]) for t in times[:-1]]
                                                for times in (a, b)]},
        '52382': {'nominal_delta_ms': delta_ms('09:37:48', '09:54:53.500'),
                  'successful_receipts_after': 15, 'later_child_errors_reported': 1},
    }


class SparseInput(io.RawIOBase):
    """Expose only the pinned footer and numeric column ranges to Arrow."""
    def __init__(self):
        self.pos = self.total = 0
        self.chunks = {}
        self.hashes = []

    def add(self, start, length):
        require(0 <= start < start + length <= LENGTH, 'range')
        self.total += length
        require(self.total <= 4_200_000, 'size cap')
        interval = f'{start}-{start + length - 1}'
        req = Request(SOURCE, headers={'Range': 'bytes=' + interval})
        with urlopen(req, timeout=15) as response:
            require(response.status == 206 and
                    response.getheader('Content-Range') == f'bytes {interval}/{LENGTH}', 'range support')
            data = response.read(length + 1)
        require(len(data) == length, 'partial column')
        self.chunks[start] = data
        self.hashes.append([interval, hashlib.sha256(data).hexdigest()])

    def tell(self):
        return self.pos

    def seekable(self):
        return True

    def readable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = (0, self.pos, LENGTH)[whence] + offset
        require(0 <= self.pos <= LENGTH, 'seek')
        return self.pos

    def read(self, size=-1):
        left = self.pos
        right = LENGTH if size < 0 else min(LENGTH, left + size)
        require(right - left <= 4_200_000, 'read bound')
        buf = bytearray(right - left)
        for start, data in self.chunks.items():
            lo, hi = max(start, left), min(start + len(data), right)
            if hi > lo:
                buf[lo-left:hi-left] = data[lo-start:hi-start]
        self.pos = right
        return bytes(buf)


def attempts(rows):
    sys.path.append(str(ROOT / '.venv/arena254/deps'))
    import pyarrow.parquet as pq

    prev = json.loads((HERE / 'agent436b.json').read_bytes())
    require(prev['revision'] == REV and prev['references']['complete'] == 554496, '436b')
    source = SparseInput()
    source.add(LENGTH - 8, 8)
    tail = source.chunks[LENGTH - 8]
    require(tail[4:] == b'PAR1', 'footer')
    length = struct.unpack('<I', tail[:4])[0]
    require(0 < length < 65528, 'metadata length')
    source.add(LENGTH - 8 - length, length)
    reader = pq.ParquetFile(source, pre_buffer=False)
    m = reader.metadata
    require(m.num_rows == 554496 and m.num_row_groups == 2, 'row groups')
    for i in range(m.num_row_groups):
        g = m.row_group(i)
        for j in range(g.num_columns):
            c = g.column(j)
            if c.path_in_schema in COLUMNS:
                source.add(c.dictionary_page_offset or c.data_page_offset, c.total_compressed_size)
    table = reader.read(columns=list(COLUMNS), use_threads=False)
    require(table['id'].null_count == 0, 'id')
    import pyarrow.compute as pc
    found = {}
    for key in sorted(rows):
        index = pc.indices_nonzero(pc.equal(table['id'], key)).to_pylist()
        require(len(index) <= 1, 'duplicate id')
        if len(index):
            found[key] = table['run_attempt'][int(index[0])].as_py()
    return found, source.hashes


def sec(t):
    return datetime.fromisoformat(t).replace(microsecond=0)


def audit_jobs(doc, key, repo, end):
    require(len(doc['jobs']) == doc['total_count'] <= 100, 'page size')
    seen = set()
    observations = []
    for job in doc['jobs']:
        require(job['id'] not in seen and job['run_id'] == key and job['run_attempt'] == 1, 'attempt')
        require(job['run_url'] == f'https://api.github.com/repos/{repo}/actions/runs/{key}', 'repository')
        seen.add(job['id'])
        steps = Counter()
        for step in job.get('steps') or []:
            if step.get('conclusion') == 'skipped':
                steps['skipped'] += 1
                continue
            if not step.get('started_at') or not step.get('completed_at'):
                steps['unknown'] += 1
                continue
            start, stop = sec(step['started_at']), sec(step['completed_at'])
            require(start <= stop, 'step interval')
            if start > end:
                kind = 'after'
            elif stop < end:
                kind = 'before'
            elif start < end < stop:
                kind = 'crossing'
            else:
                kind = 'same_second'
            name = step['name'].casefold()
            role = 'housekeeping' if name.startswith('post ') or name in ('complete job', 'set up job') else 'other'
            steps[kind + '_' + role] += 1
        finish = job.get('completed_at')
        observations.append({'job_end_offset_s': int((sec(finish)-end).total_seconds()) if finish else None,
                             'steps': dict(steps)})
    return observations


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def collect():
    rows = chosen()
    eligible, hashes = attempts(rows)
    out = {'revision': REV, 'ranges': hashes, 'registry': len(eligible),
           'sessions': 4, 'with_run': len(rows), 'first_attempt': 0,
           'cases': [], 'reports': reports(), 'qualified_incident_tasks': 0}
    stop = False
    for key, attempt in sorted(eligible.items()):
        if attempt != 1:
            continue
        repo, end = rows[key]
        out['first_attempt'] += 1
        if stop:
            out['cases'].append({'state': 'not_queried'})
            continue
        path = f'https://api.github.com/repos/{repo}/actions/runs/{key}/attempts/1/jobs?per_page=100'
        try:
            with build_opener(NoRedirect).open(Request(path, headers={'Accept': 'application/vnd.github+json'}), timeout=15) as resp:
                stop = int(resp.getheader('X-RateLimit-Remaining') or '0') < 5
                data = resp.read(1_000_001)
                require(len(data) <= 1_000_000 and resp.geturl() == path, 'response scope')
                jobs = audit_jobs(json.loads(data), key, repo, end.replace(microsecond=0))
            out['cases'].append({'state': 'available', 'jobs': jobs})
        except HTTPError as err:
            stop = err.code in (403, 429)
            out['cases'].append({'state': f'http_{err.code}'})
        except (URLError, TimeoutError):
            out['cases'].append({'state': 'unavailable'})
    return out


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--live', action='store_true', help='Read public metadata once, no job logs.')
    live = args.parse_args().live
    if live:
        print(json.dumps(collect(), indent=2, sort_keys=True))
    else:
        chosen()
        stored = json.loads(SUMMARY.read_bytes())
        require(stored['reports'] == reports(), 'recalculated time')
        require(stored['sessions'] == 4 and stored['with_run'] == 3, 'sample')
        require(stored['first_attempt'] == len(stored['cases']) <= stored['registry'] <= 3, 'eligible')
        print(json.dumps(reports(), sort_keys=True))
