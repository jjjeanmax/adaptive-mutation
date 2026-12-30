"""Only structured public metadata. No release contents, source trees or job logs."""
from base64 import b64decode
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import sys
from external306 import require, only, get, FMT
from external322 import query

REPO = 'christoph2/pyxcp'
GH = 'https://api.github.com/repos/' + REPO + '/actions/runs'
PKG = 'pyxcp'
RUNS = [47757396391, 48196225369, 48347658343, 48353978644]
SQL = """
SELECT date, version, sum(count) AS num
FROM datasets.clickpy_pypi_downloads_per_day_by_version
WHERE project='pyxcp' AND date>='2026-12-07' AND date<'2026-12-12'
AND version IN ('0.31.0','0.31.1','0.31.2','0.31.3')
GROUP BY date,version ORDER BY date,version LIMIT 20
"""


def provenance(v, filename):
    # Decode named metadata fields only. This is not signature verification.
    from cryptography import x509
    data = get(f'https://pypi.org/integrity/{PKG}/{v}/{filename}/provenance', True)
    if data is None:
        return None
    bundle = only(data['attestation_bundles'])
    pub = bundle['publisher']
    require((pub['repository'], pub['workflow'], pub['kind']) == (REPO, 'pythonapp.yml', 'GitHub'))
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
    require(attribute(14) == 'refs/heads/master')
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
                integrated=integ, log_index=index)

def jobs(run):
    result = get(GH + f'/{run}/attempts/1/jobs')
    require(result['total_count'] == len(result['jobs']))
    return result['jobs']


def collect():
    records = get(GH + '?created=2026-12-07..2026-12-09&per_page=100')
    runs = records['workflow_runs']
    require(records['total_count'] == len(runs))
    checks = []
    for i, rid in enumerate(RUNS):
        target = only(t for t in runs if t['id'] == rid)
        v = '0.31.' + str(i)
        def workflow(path):
            return only(t for t in runs if t['path'] == '.github/workflows/' + path + '.yml'
                        and t['head_sha'] == target['head_sha'] and t['event'] == 'push'
                        and t['head_branch'] == 'master' and t['created_at'] == target['created_at'])
        require(workflow('pythonapp')['id'] == rid)
        tests, ci = workflow('testing'), workflow('ci')
        tjs = jobs(tests['id'])
        require(all(j['head_sha'] == target['head_sha'] for j in tjs))
        failed = sum(j['conclusion'] == 'failure' and
                     [s['number'] for s in j['steps'] if s['conclusion']=='failure'] == [10]
                     for j in tjs)
        u = only(k for k in jobs(rid) if k['name'] == 'upload_pypi')
        require(u['head_sha'] == target['head_sha'])
        step = only(k for k in u['steps'] if k['number'] == 3)
        proven = {}
        for ext in ('.tar.gz', '-cp311-cp311-manylinux_2_28_x86_64.whl'):
            file = PKG + '-' + v + ext
            link = provenance(v, file)
            if link:
                require(link.pop('sha') == target['head_sha'])
            proven[file] = link
        checks.append(dict(version_candidate=v, run=rid, testing=tests['id'], ci=ci['id'],
                           n=len(tjs), failures_at_10=failed, ci_result=ci['conclusion'],
                           ci_updated=ci['updated_at'], last_test=max(j['completed_at'] for j in tjs),
                           queued=u['created_at'], start=step['started_at'], end=step['completed_at'],
                           result=step['conclusion'], provenance=proven))
    counts = [dict(date=r['date'], version=r['version'], num=int(r['num'])) for r in query(SQL)]
    return dict(records=checks, daily=counts)


def check(data):
    require([r['run'] for r in data['records']] == RUNS)
    for i, row in enumerate(data['records']):
        require(row['version_candidate'] == '0.31.' + str(i))
        require(row['n'] == row['failures_at_10'] == 15 and row['ci_result'] == 'failure')
        require(max(row['last_test'], row['ci_updated']) < row['queued'] <= row['start'] < row['end'])
        require(row['result'] == ('failure' if i == 3 else 'success'))
        require(len(row['provenance']) == 2)
        for link in row['provenance'].values():
            if link:
                require(link['run'] == row['run'] and link['attempt'] == 1)
                require(row['start'] <= link['integrated'] <= row['end'])
            elif i in (0, 2):
                raise ValueError('missing primary link')
    day = [r for r in data['daily'] if r['date'] == '2026-12-09']
    require([(r['version'], r['num']) for r in day] ==
            [('0.31.0', 947), ('0.31.1', 2254), ('0.31.2', 1708)])
    require(all(r['num'] > 0 and r['version'] != '0.31.3' for r in data['daily']))


if __name__ == '__main__':
    dest = Path(__file__).with_suffix('.json')
    require(sys.argv[1:] in ([], ['--capture'], ['--live']))
    data = collect() if sys.argv[1:] else json.loads(dest.read_bytes())
    check(data)
    if sys.argv[1:] == ['--capture']:
        with dest.open('x', encoding='utf8', newline='\n') as stream:
            json.dump(data, stream, sort_keys=True, indent=2)
            stream.write('\n')
    require(data == json.loads(dest.read_bytes()))
    print('Compared', len(data['records']), 'workflows and', len(data['daily']), 'daily aggregates.')
