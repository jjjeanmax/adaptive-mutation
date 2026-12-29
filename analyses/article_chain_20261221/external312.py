"""Only public metadata records for frozen OpenShift CI job IDs."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import statistics
from urllib.parse import quote
from urllib.error import HTTPError
from urllib.request import urlopen


HERE = Path(__file__).with_suffix('.json')
BASE = 'https://storage.googleapis.com/'
BUCKET = 'test-platform-results-public'
PREFIX = 'logs/periodic-ci-openshift-release-main-ci-4.23-e2e-gcp-ovn/'
HISTORY = 'https://prow.ci.openshift.org/job-history/' + BUCKET + '/' + PREFIX[:-1]
IDS = (
    '2135636190194307072', '2133099411146805248', '2130562612201525248', '2127813211129384960',
    '2125282748833730560', '2122739256785899520', '2120202468775170048', '2117665799148670976',
    '2115128661261684736', '2112591722901934080', '2110054883150270464', '2107517975534768128',
    '2104981210986975232', '2102444388029304832', '2102030216300859392', '2100944667402047488',
    '2100348841327857664', '2099905936268201984', '2099477919557488640', '2098314233803444224',
)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(bid, source):
    check(bid in IDS and source in ('podinfo', 'prowjob', 'finished', 'finished_obj', 'podinfo_obj', 'prowjob_obj'), 'scope')
    key = PREFIX + bid + '/'
    if source.endswith('_obj'):
        url = (BASE + 'storage/v1/b/' + BUCKET + '/o/' +
               quote(key + source[:-4] + '.json', safe='') + '?fields=timeCreated,updated')
    else:
        url = BASE + BUCKET + '/' + key + source + '.json'
    with urlopen(url, timeout=25) as res:
        check(res.status == 200 and res.geturl() == url, 'unexpected public route')
        return json.loads(res.read(1_000_000))


def sample(bid):
    try:
        p = fetch(bid, 'podinfo')['pod']
    except HTTPError as err:
        if err.code != 404:
            raise
        return dict(build=bid, missing='podinfo_http_404')
    except json.JSONDecodeError:
        return dict(build=bid, missing='podinfo_no_json')
    q = fetch(bid, 'prowjob')
    tags = p['metadata']['labels']
    check(tags['prow.k8s.io/build-id'] == bid == q['status']['build_id'], 'build ID')
    check(tags['prow.k8s.io/id'] == q['metadata']['name'], 'Prow job ID')
    containers = p['status']['containerStatuses']
    parts = {a['name']: a['state']['terminated'] for a in containers if a['name'] in ('test', 'sidecar')}
    check(len(parts) == 2 and all(a['restartCount'] == 0 for a in containers), 'container state')
    f = fetch(bid, 'finished')
    o = fetch(bid, 'finished_obj')
    p_obj = fetch(bid, 'podinfo_obj')
    q_obj = fetch(bid, 'prowjob_obj')
    check(all(r['timeCreated'] == r['updated'] for r in (o, p_obj, q_obj)), 'object changed')
    return dict(build=bid, test_end=parts['test']['finishedAt'],
                test_exit=parts['test']['exitCode'], sidecar_end=parts['sidecar']['finishedAt'],
                status_time=datetime.fromtimestamp(f['timestamp'], timezone.utc).isoformat(),
                status=f['result'], created=o['timeCreated'],
                pod_created=p_obj['timeCreated'], final_created=q_obj['timeCreated'],
                final=q['status']['completionTime'], outcome=q['status']['state'])


def collect():
    with ThreadPoolExecutor(max_workers=2) as executor:
        return list(executor.map(sample, IDS))


def ms(after, before):
    d = datetime.fromisoformat(after) - datetime.fromisoformat(before)
    check(d.microseconds % 1000 == 0, 'not millisecond-aligned')
    return (d.days * 86400 + d.seconds) * 1000 + d.microseconds // 1000


def summary(delays):
    return [min(delays), statistics.median(delays), max(delays)]


def score(rows):
    check(tuple(r['build'] for r in rows) == IDS and len(set(IDS)) == len(IDS), 'frozen sample')
    selected = [r for r in rows if 'missing' not in r]
    check(all(r['status'].lower() == r['outcome'] ==
              ('success' if r['test_exit'] == 0 else 'failure') for r in selected), 'result')
    def deltas(key, start='test_end'):
        return [ms(r[key], r[start]) for r in selected]
    archived = deltas('created')
    # Conditional lower bounds: one-second truncation and 1 ms timestamp rounding.
    # No assumption of known synchronization error for any real clock pair.
    sensitivity = {str(error): sum(d - 1000 - 1 - error > 250 for d in archived)
                   for error in (0, 10, 50, 100, 250, 500)}
    return dict(total=len(rows), usable=len(selected),
                excluded=dict(Counter(r['missing'] for r in rows if 'missing' in r)),
                outcomes=dict(Counter(r['outcome'] for r in selected)),
                status_same_second=sum(v == 0 for v in deltas('status_time')),
                ms_min_median_max={k: summary(deltas(k)) for k in
                                   ('created', 'sidecar_end', 'final', 'pod_created', 'final_created')},
                same_storage_final_after_status_ms=summary(deltas('final_created', 'created')),
                same_storage_pod_after_status_ms=summary(deltas('pod_created', 'created')),
                same_storage_final_over_250=sum(v > 250 for v in deltas('final_created', 'created')),
                status_over_250_if_error_bounded_ms=sensitivity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true', help='Verify public status metadata')
    args = parser.parse_args()
    saved = json.loads(HERE.read_text(encoding='utf8'))
    result = score(saved['rows'])
    check(result == saved['results'], 'stored calculation differs')
    if args.live:
        current = collect()
        check(current == saved['rows'], 'published metadata changed or expired')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
