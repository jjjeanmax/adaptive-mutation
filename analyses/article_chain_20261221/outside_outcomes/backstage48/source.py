"""Read public workflow metadata only. Never fetch linked logs, artifacts or event targets."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import html
import json
import re
from urllib.request import urlopen

API = 'https://api.github.com/repos/backstage/backstage'
PUBLIC = 'https://app.stepsecurity.io/github/backstage/backstage/actions/runs/'
RUN_LIST = '29f8f172d353559d188383ffb0a89a1c6b501775eabc522ee6d6ec4be550ae67'
CONTROL = (30860542352, 30860906786, 30853738205)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def nanos(value):
    """No timezone guessing, floating point or sub-microsecond truncation."""
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z', value)
    require(m, 'expected a UTC timestamp')
    whole = datetime.fromisoformat(m[1]).replace(tzinfo=timezone.utc)
    delta = whole - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10**9 + int((m[2] or '').ljust(9, '0'))


def metadata(url):
    with urlopen(url, timeout=30) as f:
        raw = f.read(4_000_001)
    require(len(raw) < 4_000_001, 'oversize public response')
    return raw.decode('utf-8')


def incident():
    body = json.loads(metadata(API + '/issues/35100'))['body']
    ids = list(dict.fromkeys(int(i) for i in re.findall(re.escape(PUBLIC) + r'(\d+)', body)))
    require(sha256(json.dumps(ids).encode()).hexdigest() == RUN_LIST, 'report run list changed')
    # The last of the four example rows in the investigator's report is the
    # matching criterion. Compare locally; never follow or output its content.
    example = re.findall(r'^\s*\x60?(\d\d:\d\d:\d\d\.\d+Z)\s+([^\s\x60]+)', body, re.M)
    require(len(example) == 4 and example[-1][0] == '10:01:00.673Z', 'example changed')
    return ids, example[-1][1]


def observed(page):
    s = html.unescape(page).replace('\\"', '"')
    decoder = json.JSONDecoder()
    result = {}
    for match in re.finditer(r'\{"jobId":', s):
        try:
            row, _ = decoder.raw_decode(s, match.start())
        except ValueError:
            continue
        if 'startedAt' in row and 'steps' in row:
            require(row['jobId'] not in result, 'duplicate public job')
            result[row['jobId']] = row
    return result


def jobs(run, marked, group):
    url = API + f'/actions/runs/{run}/jobs'
    response = json.loads(metadata(url))
    gh = response['jobs']
    require(len({j['id'] for j in gh}) == len(gh) == response['total_count'] == 2,
            'unexpected GitHub job count')
    view = observed(metadata(PUBLIC + str(run)))
    require(not view or set(view) == {j['id'] for j in gh}, 'job keys do not match')
    require(view or group != 'reported', 'missing public run')
    pairs = []
    for job in sorted(gh, key=lambda x: x['id']):
        key = job['id']
        require(job['run_id'] == run and job['conclusion'] in ('success', 'cancelled'),
                'unexpected job')
        fields = dict(gh=[nanos(job['started_at']), nanos(job['completed_at'])],
                      status=job['conclusion'], source=None, events=[], matches=[])
        if view:
            src = view[key]
            require(src['conclusion'] in ('success', 'cancelled', ''), 'unknown status')
            fields['source'] = [nanos(src['startedAt']), nanos(src['completedAt']), src['conclusion']]
            prefix = f'https://github.com/backstage/backstage/actions/runs/{run}/job/{key}'
            rows = []
            for entry in src['steps']:
                require(re.fullmatch(re.escape(prefix) + r'#step:\d+:\d+', entry['stepUrl']),
                        'event references a different job')
                rows.append((nanos(entry['timestamp']), entry['destination'] == marked))
            for i, (stamp, selected) in enumerate(sorted(rows)):
                fields['events'].append(stamp)
                if selected:
                    fields['matches'].append(i)
        pairs.append(fields)
    return pairs


def collect():
    ids, marked = incident()
    plan = [('reported', i) for i in ids] + [('earlier', i) for i in CONTROL]
    with ThreadPoolExecutor(2) as pool:
        out = list(pool.map(lambda p: jobs(p[1], marked, p[0]), plan))
    # Use one common origin so overlaps are still measurable across different runs.
    base = min(j['gh'][0] for pair in out for j in pair)
    for pair in out:
        for j in pair:
            for span in (j['gh'], j['source']):
                if span is not None:
                    span[0] -= base
                    span[1] -= base
            j['events'] = [v - base for v in j['events']]
    return {'reported': out[:len(ids)], 'earlier': out[len(ids):]}
