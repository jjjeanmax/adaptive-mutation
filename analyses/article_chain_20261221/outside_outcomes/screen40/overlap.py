"""Cross-check only report identifiers, catalog labels and UTC times.
Never follow the URLs from the catalogs or retrieve referenced report bodies.
"""
from collections import Counter
import csv
from hashlib import sha256
import io
from urllib.request import urlopen
import zipfile


ORIGINAL = ('https://transluce.org/data/urlquery-agent-activity-2026-09-23.zip',
            '969a13fbd7d80d7e1556eef58a347f52ecdd85661c541f6c0d1d6f5e2a86570d',
            'urlquery-agent-activity-2026-09-22-v5/all-reports.csv')
EXPANDED = ('https://www.asymmetricsecurity.com/media/asymmetric-urlquery-reports-2026-09-26.zip',
            'eb36705b997774b4ac9fcc391b5dc63c45836c5766e1ae4955e2ed5bc1ff4f60',
            'asymmetric-urlquery-reports-2026-09-26/reports.csv')


def rows(source):
    url, digest, member = source
    with urlopen(url, timeout=30) as reply:
        data = reply.read(5_000_000)
    if sha256(data).hexdigest() != digest:
        raise ValueError('catalog changed')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        with io.TextIOWrapper(archive.open(member), encoding='utf-8', newline='') as csvdata:
            yield from csv.DictReader(csvdata)


def collect():
    original = {}
    for r in rows(ORIGINAL):
        key = r['report_id']
        if not key or key in original:
            raise ValueError('missing or duplicate identifier')
        original[key] = r['report_date_utc'],r['disposition']
    seen, matched, staged = set(), Counter(), Counter()
    for r in rows(EXPANDED):
        key = r['report_id']
        timestamp = r['report_date_utc']
        if not key or key in seen or r['timestamp_precision'] != 'second':
            raise ValueError('unusable row')
        seen.add(key)
        if r['in_transluce_v5'] != ('true' if key in original else 'false'):
            raise ValueError('source tag mismatch')
        if key in original and original[key][0] != timestamp:
            raise ValueError('different timestamp')
        source = original[key][1] if key in original else 'additional'
        matched[source,bool(r['matched_queries'])] += 1
        staged[timestamp,source] += 1
    if not set(original) <= seen:
        raise ValueError('missing prior reports')
    by_second = Counter()
    for (timestamp, source), n in staged.items():
        by_second[timestamp] += n
    shared = [t for t,n in by_second.items() if n>1]
    result = dict(previous=len(original), combined=len(seen), duplicate_seconds=len(shared),
                  duplicate_reports=sum(by_second[t] for t in shared),
                  additional_sharing_second_with_included=sum(staged[t,'additional'] for t in shared
                                                              if staged[t,'included']),
                  families={s:[matched[s,False],matched[s,True]]
                            for s in sorted({s for s,_ in matched})})
    return result


if __name__ == '__main__':
    print(collect())
