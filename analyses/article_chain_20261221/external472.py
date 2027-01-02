"""Read public release metadata, never download executable or archive contents."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from time import sleep
from urllib.request import Request, urlopen


GH = 'https://api.github.com/repos/pandas-dev/pandas/releases'
PYPI = 'https://pypi.org/pypi/pandas'
ZEN = 'https://zenodo.org/api/records/24692789/versions?size=25'
DC = 'https://api.datacite.org/dois/'
CONCEPT = '10.5281/zenodo.3509134'
EXPECTED = {
    'Bot': 4,
    'Bot_files': 232,
    'Bot_published_after_last': 4,
    'Bot_published_before_first': 0,
    'User': 14,
    'User_files': 659,
    'User_published_after_last': 0,
    'User_published_before_first': 14,
    'after_release': 18,
    'archive_then_registered': 17,
    'asset_created_early': 7,
    'both_early_and_equal': 6,
    'both_marks_early': 7,
    'datacite': '11525c13abc130c285f8b057edf63c969260f36efc2d0807fedb60d38d7f655c',
    'datacite_before_first': 14,
    'digest_equal': 17,
    'github': 'd813ec3a65ed810787c316e8a5a77ba0de3783a7015af83cb23946af410805e3',
    'over_hour': 1,
    'pypi': '33f78c8311c1f4edc3f89dd41f7e35dff2c4ead0906489b58730330846c081f7',
    'registered_first_in_same_second': 1,
    'same_clock_second': 1,
    'zenodo': '4d2503cd500972beb806427ff76e4451e4b4f9f4129563d189040f5bffb7cc1b',
    'zenodo_before_first': 14
}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def check(ok):
    if not ok:
        raise ValueError('inconsistent release metadata or aggregate')


def us(stamp):
    delta = datetime.fromisoformat(stamp.replace('Z', '+00:00')) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def get(url):
    req = Request(url, headers={'Accept': 'application/json', 'User-Agent': 'Lab-replication/1'})
    with urlopen(req, timeout=30) as f:
        check(f.geturl() == url and f.info().get_content_type() == 'application/json')
        b = f.read(15_000_001)
    check(len(b) <= 15_000_000)
    return json.loads(b)


def source(row):
    check(not row['draft'] and row['author']['type'] in ('Bot', 'User'))
    asset, = row['assets']
    check(asset['state'] == 'uploaded' and re.fullmatch('sha256:[0-9a-f]{64}', asset['digest']))
    return (row['author']['type'], us(row['published_at']), us(asset['created_at']),
            us(asset['updated_at']), asset['name'], asset['size'], asset['digest'][7:])


def receipt(files):
    check(len(set(f['filename'] for f in files)) == len(files))
    data = sorted((us(f['upload_time_iso_8601']), f['packagetype'], f['filename'],
                   f['size'], f['digests']['sha256']) for f in files)
    return data


def sources():
    # Keep whole calendar years. Fail closed if a page no longer spans the interval.
    rel = get(GH + '?per_page=50')
    zen = get(ZEN)['hits']['hits']
    check(rel[-1]['published_at'][:4] < '2025' and zen[-1]['created'][:4] < '2025')
    gh = {}
    for item in rel:
        if item['published_at'][:4] in ('2025', '2026'):
            tag = item['tag_name']
            check(tag not in gh and re.fullmatch(r'v\d+\.\d+\.\d+(?:rc\d+)?', tag))
            gh[tag] = source(item)
    py = get(PYPI + '/json')['releases']
    versions = {tag: receipt(py[tag[1:]]) for tag in gh}
    records = {}
    for item in zen:
        if item['created'][:4] not in ('2025', '2026'):
            continue
        tag = item['metadata']['version']
        check(tag in gh and tag not in records and item['conceptdoi'] == CONCEPT)
        link = 'https://github.com/pandas-dev/pandas/tree/' + tag
        check(any(x['identifier'] == link and x['relation'] == 'isSupplementTo'
                  for x in item['metadata']['related_identifiers']))
        check(item['status'] == 'published' and len(item['files']) == 1 and item['files'][0]['size'] > 0)
        doi = item['doi']
        check(doi == '10.5281/zenodo.' + str(item['id']) and re.fullmatch(r'10\.5281/zenodo\.\d+', doi))
        records[tag] = (doi, us(item['created']), link)
    check(records.keys() == gh.keys())
    dates = {}
    for tag, (doi, _, link) in records.items():
        response = get(DC + doi)['data']
        reg = response['attributes']
        check(response['id'] == doi and reg['version'] == tag and reg['state'] == 'findable')
        identifiers = {(x['relationType'], x['relatedIdentifier']) for x in reg['relatedIdentifiers']}
        check({('IsSupplementTo', link), ('IsVersionOf', CONCEPT)} <= identifiers)
        dates[tag] = (doi, us(reg['registered']))
        sleep(0.1)
    return gh, versions, records, dates


def summary(gh, py, zen, dc):
    counts = Counter()
    mismatched = []
    for tag, (role, pub, created, updated, name, size, digest) in gh.items():
        counts[role] += 1
        check(created <= updated)
        files = py[tag]
        first, last = files[0][0], files[-1][0]
        src, = [f for f in files if f[1] == 'sdist']
        check((name, size) == src[2:4])
        same = digest == src[4]
        if not same:
            mismatched.append(tag)
        counts[role + '_files'] += len(files)
        counts[role + '_published_before_first'] += int(pub < first)
        counts[role + '_published_after_last'] += int(pub > last)
        check((max(pub, created) < first) == (max(pub, updated) < first))
        counts['asset_created_early'] += int(max(pub, created) < first)
        counts['both_marks_early'] += int(max(pub, updated) < first)
        counts['digest_equal'] += int(same)
        counts['both_early_and_equal'] += int(max(pub, updated) < first and same)
        ztime, dtime = zen[tag][1], dc[tag][1]
        check((ztime < first and dtime < first) if role == 'User' else (last < ztime and last < dtime))
        counts['zenodo_before_first'] += int(ztime < first)
        counts['datacite_before_first'] += int(dtime < first)
        counts['archive_then_registered'] += int(ztime < dtime)
        counts['same_clock_second'] += int(ztime // 1_000_000 == dtime // 1_000_000)
        counts['registered_first_in_same_second'] += int(dtime < ztime and ztime // 1_000_000 == dtime // 1_000_000)
        counts['after_release'] += int(pub < min(ztime, dtime))
        counts['over_hour'] += int(dtime - pub > 3600_000_000)
    # Check the exception independently through two single-version endpoints.
    check(mismatched == ['v3.0.5'])
    tag, = mismatched
    check(source(get(GH + '/tags/' + tag)) == gh[tag])
    check(receipt(get(PYPI + '/' + tag[1:] + '/json')['urls']) == py[tag])
    return dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    data = sources()
    results = summary(*data)
    for name, rows in zip(('github', 'pypi', 'zenodo', 'datacite'), data):
        results[name] = sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if args.verify:
        check(results == EXPECTED)
    print(json.dumps(results, sort_keys=True))


if __name__ == '__main__':
    main()
