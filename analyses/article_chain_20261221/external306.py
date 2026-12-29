"""Read only public metadata. No repository sources, binaries, Actions logs or user fields saved.

python -B external306.py              # offline consistency check
python -B external306.py --live       # compare current public data with the projection
python -B external306.py --capture    # first creation only
"""
from base64 import b64decode
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler

DEST = Path(__file__).with_suffix('.json')
REPO = '54yyyu/zotero-mcp'
API = 'https://api.github.com/'
HOME = API + 'repos/' + REPO + '/'
PKG = 'zotero-mcp-server'
VERSIONS = {
    '0.18.0': (48421992579, 1, 945),
    '0.18.1': (48597476878, 3, 954),
    '0.18.2': (48647289862, 1, 956),
}
OSV = 'MAL-2026-21771'
GHSA = 'GHSA-997x-r2vh-w8r5'
ACTION = 'Run pypa/gh-action-pypi-publish@release/v1'
FMT = '%Y-%m-%dT%H:%M:%SZ'


def require(ok, reason='unexpected source metadata'):
    if not ok:
        raise ValueError(reason)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(url, allow_404=False):
    parsed = urlsplit(url)
    require(parsed.scheme == 'https' and parsed.netloc in {
        'api.github.com', 'pypi.org', 'api.osv.dev', 'rekor.sigstore.dev', 'registry.modelcontextprotocol.io'})
    for attempt in range(3):
        try:
            with build_opener(NoRedirect).open(url, timeout=15) as stream:
                raw = stream.read(2_000_001)
                require(len(raw) <= 2_000_000)
                return json.loads(raw)
        except HTTPError as exc:
            if allow_404 and exc.code == 404:
                return None
            if exc.code < 500 or attempt == 2:
                raise
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(2**attempt)


def keep(record, *keys):
    return {k: record[k] for k in keys}


def only(items):
    result, = items
    return result


def files(v):
    return ['zotero_mcp_server-' + v + ext for ext in ('-py3-none-any.whl', '.tar.gz')]


def provenance(v, filename):
    # Decode named metadata fields only. This is not signature verification.
    from cryptography import x509
    data = get(f'https://pypi.org/integrity/{PKG}/{v}/{filename}/provenance', True)
    if data is None:
        return None
    bundle = only(data['attestation_bundles'])
    pub = bundle['publisher']
    require((pub['repository'], pub['workflow'], pub['kind']) == (REPO, 'release.yml', 'GitHub'))
    att = only(bundle['attestations'])
    subject = only(json.loads(b64decode(att['envelope']['statement']))['subject'])
    require(subject['name'] == filename)
    mat = att['verification_material']
    cert = x509.load_der_x509_certificate(b64decode(mat['certificate']))
    entry = only(mat['transparency_entries'])

    def attribute(index):
        # Fulcio short UTF8String OIDs only. Do not regex past a DER field boundary.
        oid = x509.ObjectIdentifier('1.3.6.1.4.1.57264.1.' + str(index))
        raw = cert.extensions.get_extension_for_oid(oid).value.value
        require(len(raw) < 130 and raw[:2] == bytes([12, len(raw)-2]))
        return raw[2:].decode('ascii')

    require(attribute(12) == 'https://github.com/'+REPO)
    require(attribute(14) == 'refs/tags/v'+v)
    key = re.fullmatch(re.escape('https://github.com/'+REPO) +
                       r'/actions/runs/(\d+)/attempts/(\d+)', attribute(21))
    require(key is not None)
    index = int(entry['logIndex'])
    require(index > 0)
    independent = only(get('https://rekor.sigstore.dev/api/v1/log/entries?logIndex='+str(index)).values())
    require(independent['logIndex'] == index and independent['body'] == entry['canonicalizedBody']
            and independent['integratedTime'] == int(entry['integratedTime']))
    integ = datetime.fromtimestamp(int(entry['integratedTime']), timezone.utc).strftime(FMT)
    return dict(run=int(key[1]), attempt=int(key[2]), sha=attribute(13),
                file_sha256=subject['digest']['sha256'], integrated=integ, log_index=index)


def attempt(v, run, n):
    base = HOME + f'actions/runs/{run}/attempts/{n}'
    r = get(base)
    require((r['event'], r['head_branch'], r['id'], r['run_attempt'], r['path']) ==
            ('push', 'v'+v, run, n, '.github/workflows/release.yml'))
    j = get(base+'/jobs')
    require(j['total_count'] == len(j['jobs']))
    out = keep(r, 'id', 'run_attempt', 'head_sha', 'run_started_at', 'conclusion')
    for name in ('publish', 'publish-registry'):
        job = only(x for x in j['jobs'] if x['name'] == name)
        require((job['run_id'], job['run_attempt'], job['head_sha']) == (run, n, r['head_sha']))
        item = keep(job, 'id', 'created_at', 'started_at', 'completed_at', 'conclusion')
        if job['conclusion'] != 'skipped':
            expected = ACTION if name == 'publish' else 'Publish to the MCP Registry'
            step = only(s for s in job['steps'] if s['name'] == expected)
            item['step'] = keep(step, 'name', 'started_at', 'completed_at', 'conclusion')
        out[name] = item
    return out


def version(v):
    run, count, number = VERSIONS[v]
    attempts = [attempt(v, run, i+1) for i in range(count)]
    pr = get(HOME + f'pulls/{number}')
    require(pr['title'] == 'Release '+v and pr['base']['ref'] == 'main')
    pr = keep(pr, 'number', 'created_at', 'merged_at', 'merge_commit_sha')
    records = {name: provenance(v, name) for name in files(v)}
    uploads = get(f'https://pypi.org/pypi/{PKG}/{v}/json', True)
    receipt = {}
    if uploads is not None:
        require({u['filename'] for u in uploads['urls']} == set(files(v)))
        for u in uploads['urls']:
            require(u['digests']['sha256'] == records[u['filename']]['file_sha256'])
            receipt[u['filename']] = u['upload_time_iso_8601']
    server = get('https://registry.modelcontextprotocol.io/v0.1/servers/'
                 'io.github.54yyyu%2Fzotero-mcp/versions/'+v, True)
    mcp = None
    if server is not None:
        require(server['server']['version'] == v)
        mcp = server['_meta']['io.modelcontextprotocol.registry/official']['publishedAt']
    return dict(attempts=attempts, request=pr, provenance=records, uploads=receipt,
                mcp_published=mcp)


def capture():
    rows = {v: version(v) for v in VERSIONS}
    warning = get(HOME + 'issues/comments/7595962280')
    owner = get(HOME + 'issues/comments/7609083777')
    for c in (warning, owner):
        require(c['issue_url'] == HOME+'issues/955' and c['updated_at'] == c['created_at'])
    require(all(x in warning['body'].lower() for x in ['0.18.1', 'ghcr', 'compromised']))
    require('0.18.2' not in warning['body'])
    require(owner['author_association'] == 'OWNER')
    require(all(x in owner['body'] for x in ['0.18.0 is clean', 'not published by the maintainer',
                                             '0.18.2 was never published to PyPI']))
    osv = get('https://api.osv.dev/v1/vulns/'+OSV)
    a = only(osv['affected'])
    require(a['package']['name'] == PKG and a['versions'] == ['0.18.1'])
    history = get(API + 'repos/ossf/malicious-packages/commits?path=osv/malicious/pypi/'
                  + PKG + '/' + OSV + '.json&per_page=100')
    require(0 < len(history) < 100)
    first = min(history, key=lambda x: x['commit']['committer']['date'])
    advisory = get(API + 'advisories/'+GHSA)
    b = only(advisory['vulnerabilities'])
    require(b['package']['name'] == PKG and b['vulnerable_version_range'] == '= 0.18.1')
    return dict(rows=rows, public_notice=warning['created_at'], owner=owner['created_at'],
                osv=keep(osv, 'id', 'published'), commit=first['sha'],
                committed=first['commit']['committer']['date'], ghsa=advisory['published_at'])


def dt(x):
    return datetime.fromisoformat(x.replace('Z', '+00:00'))


def elapsed(later, earlier):
    return (dt(later)-dt(earlier)).total_seconds()


def metrics(data):
    require(set(data['rows']) == set(VERSIONS))
    out = {}
    seen = set()
    for v, (run, count, number) in VERSIONS.items():
        record = data['rows'][v]
        attempts = record['attempts']
        pr = record['request']
        require(len(attempts) == count and pr['number'] == number)
        first = attempts[0]
        step = first['publish']['step']
        history = []
        for n, a in enumerate(attempts, 1):
            require((a['id'], a['run_attempt'], a['head_sha']) == (run, n, first['head_sha']))
            job = a['publish']
            require(job['step']['name'] == ACTION and job['id'] not in seen)
            seen.add(job['id'])
            require(job['started_at'] <= job['step']['started_at'] <= job['step']['completed_at']
                    <= job['completed_at'])
            history.append(max(job['created_at'], a['run_started_at']) <= job['step']['started_at'])
        require(history == [True] + [False]*(count-1))
        require(all(a['publish']['step'] == step for a in attempts))
        require(set(record['provenance']) == set(files(v)))
        n_files = n_simple = n_time = n_attested = 0
        for file, evidence in record['provenance'].items():
            if evidence is None:
                continue
            n_files += 1
            by_run = [a for a in attempts if a['id'] == evidence['run']
                      and a['head_sha'] == evidence['sha']]
            by_time = [a for a in by_run if a['publish']['step']['started_at'] <=
                       evidence['integrated'] <= a['publish']['step']['completed_at']]
            exact = only(a for a in by_time if a['run_attempt'] == evidence['attempt'])
            require(exact is first)
            n_simple += len(by_run)
            n_time += len(by_time)
            n_attested += 1
            if file in record['uploads']:
                require(dt(step['started_at']) <= dt(record['uploads'][file]) <= dt(step['completed_at']))
        require(n_files == (0 if v == '0.18.2' else 2))
        require(n_files * count == n_time)
        merged_before = bool(pr['merged_at'] and pr['merged_at'] <= step['started_at'] and
                             pr['merge_commit_sha'] == first['head_sha'])
        out[v] = dict(valid_starts=history, same_run=n_simple, matching_time=n_time,
                      exact_attempt=n_attested, merged_before=merged_before,
                      public_notice_minus_step_start=elapsed(data['public_notice'], step['started_at']),
                      owner_minus_step_start=elapsed(data['owner'], step['started_at']))
    good, bad, refused = (data['rows'][v] for v in VERSIONS)
    require(len({x['log_index'] for r in (good, bad) for x in r['provenance'].values()}) == 4)
    require([x['attempts'][0]['publish']['step']['conclusion'] for x in (good,bad,refused)] ==
            ['success', 'success', 'failure'])
    require([x['conclusion'] for x in bad['attempts']] == ['failure','failure','success'])
    require([out[v]['merged_before'] for v in VERSIONS] == [True,False,True])
    require(len(good['uploads']) == 2 and not bad['uploads'] and not refused['uploads'])
    require(good['mcp_published'] and not bad['mcp_published'] and not refused['mcp_published'])
    start = bad['attempts'][0]['publish']['step']['started_at']
    out['alerts_minus_first_incident_step'] = {
        'osv_published_field': elapsed(data['osv']['published'], start),
        'first_observed_commit': elapsed(data['committed'], start),
        'ghsa': elapsed(data['ghsa'], start),
        'pr_opened': elapsed(bad['request']['created_at'], start),
    }
    out['normal_mcp_minus_step_end'] = elapsed(good['mcp_published'],
        good['attempts'][0]['publish-registry']['step']['completed_at'])
    return out


if __name__ == '__main__':
    args = sys.argv[1:]
    require(args in ([], ['--live'], ['--capture']))
    if args:
        payload = capture()
        payload['results'] = metrics(payload)
        if args == ['--capture']:
            with DEST.open('x', encoding='utf8', newline='\n') as stream:
                json.dump(payload, stream, sort_keys=True, indent=2)
                stream.write('\n')
        else:
            require(payload == json.loads(DEST.read_text('utf8')), 'source projection changed')
    else:
        payload = json.loads(DEST.read_text('utf8'))
        require(payload['results'] == metrics(payload), 'projection mismatch')
    print(json.dumps(payload['results'], sort_keys=True))
