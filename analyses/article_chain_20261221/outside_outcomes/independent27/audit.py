"""Admission audit, 2026-12-22. No predictions or access to private incident data."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
HF = 'https://huggingface.co/datasets/'
STATS = 'https://datasets-server.huggingface.co/statistics?dataset={}&config=default&split={}'
FLEET = 'maslennikovds/coding-agent-fleet-incidents/resolve/9b411442a6b9bf641ef68fba2e47f98564ef9c85/'
JOBS = 'JohnVeds15/unattended-agent-failure-corpus/resolve/6f585bf8f763943545e7fb271ba855b9c307008e/'
GX = 'GXCafe/ai-agent-failure-logs'
CAT = 'emmanuelgjr/genai-incidents'
GX_REV = '100eeac5bc905077e4460b32a7c4afec229968df'
CAT_REV = 'db19793abffa759975a02380fae5ceede403e4a7'
DOC_REV = 'aa10fc4f2b37224547daaa3f82fba9b97241c73b'
ASSETS = {
    'fleet': (HF+FLEET+'incidents.jsonl',
              '312de6ed33773aa34aea8e5cc308989f7f6330d92d08fe9e8102972332896324', None),
    'jobs': (HF+JOBS+'data/2026-10-06.jsonl',
             'c55aabb5a1fdd1b427442ce342c120bac26000b39c87a66671153863e76ae982', None),
    'train': (STATS.format(GX, 'train'),
              'a6d954cabc8b2d20f1ddb8514d2fc59e34b81986298ba68a0eadc96aab42aa68', GX_REV),
    'test': (STATS.format(GX, 'test'),
             '99d0085384c4333bc74bd39c231cb238341a07ec0f174091ff9ff19d90ff268f', GX_REV),
    'catalog': (STATS.format(CAT, 'train'),
                '9de2856be3dcb6f19a24db805a943410289bba3c5330a9052e1f3f31d837aa5f', CAT_REV),
    'manifest': (HF+CAT+'/resolve/'+CAT_REV+'/build_manifest.json',
                 '4fa15cdbb1aaa10c9949e58d6f7745cdf3d5e6dc458c6ab861733ba8461df727', None),
    'schema': (HF+CAT+'/resolve/'+CAT_REV+'/README.md',
               '1974f14e0c9ded9287c9c39841555a2ad7bc1eadd61dc8f75e77d5eadfa21fe3', None),
    'dictionary': ('https://raw.githubusercontent.com/emmanuelgjr/genai_incidents/'
                   +DOC_REV+'/docs/DATA_DICTIONARY.md',
                   '17f5c2865752611da49e9165103aa6f2d9f0bbb71d85348bdc5f4034961c7ef6', None),
    'gx_schema': (HF+GX+'/resolve/'+GX_REV+'/cleaned/README.md',
                  '64810d09f3a8e0c44bd0781f57b38d1ec23d49914a42842aaf7e42392b8b27f7', None),
}
LEDGERS = {
    'fleet': 'class class_id date what_happened impact cause_commit fix_commit rule',
    'jobs': 'date class class_title mechanism consequence instance fix'
}


def require(test, why):
    if not test:
        raise ValueError(why)


def verify_asset(name, content, revision):
    _, digest, expected = ASSETS[name]
    require(not expected or revision == expected, 'dataset revision changed: '+name)
    require(hashlib.sha256(content).hexdigest() == digest, 'checksum mismatch: '+name)
    return content.decode('utf-8')


def fetch(name):
    with urlopen(ASSETS[name][0], timeout=30) as f:
        return verify_asset(name, f.read(65536), f.headers.get('x-revision'))


def ledger(name, source):
    # Discard prose and private commit references. Keep only group sizes and flags.
    days, dates, classes, references = Counter(), Counter(), Counter(), Counter()
    for line in source.splitlines():
        obj = json.loads(line)
        require(set(obj) == set(LEDGERS[name].split()), 'recheck ledger fields')
        stamp = obj['date']
        dt = datetime.fromisoformat(stamp)
        require(stamp in (dt.date().isoformat(), dt.isoformat(timespec='minutes')), 'precision')
        days[dt.date()] += 1
        dates[stamp] += 1
        classes[obj.get('class_id', obj['class'])] += 1
        if name == 'fleet':
            cause, fix = bool(obj['cause_commit']), bool(obj['fix_commit'])
            references['cause'] += cause
            references['fix'] += fix
            references['both'] += cause and fix
    return dict(columns=sorted(LEDGERS[name].split()), n=sum(days.values()),
                classes=len(classes), per_day=sorted(days.values()),
                literal_timestamp_groups=sorted(dates.values()),
                minute_precision=sum(n for t,n in dates.items() if 'T' in t),
                links=dict(references))


def stats(source):
    raw = json.loads(source)
    require(raw['partial'] is False, 'partial statistics')
    rows = raw['statistics']
    columns = {s['column_name']: s['column_statistics'] for s in rows}
    require(len(rows) == len(columns), 'duplicate statistics')
    return raw['num_examples'], columns


def extract(gather):
    sample = {name:ledger(name, gather(name)) for name in LEDGERS}
    sample['gx'] = {}
    gx_card = gather('gx_schema')
    for split in ('train', 'test'):
        n, col = stats(gather(split))
        require(set(col)==set('id text label sub_labels stage model at'.split()), 'GX fields')
        require('5436 cleaned' in gx_card and 'failure class' in gx_card, 'GX semantics')
        require(col['at']['nan_count']==0, 'missing GX at')
        sample['gx'][split] = dict(n=n, columns=sorted(col), first=col['at']['min'],
                                   last=col['at']['max'], labels=col['label']['frequencies'],
                                   stages=col['stage']['frequencies'])
    n, col = stats(gather('catalog'))
    manifest = json.loads(gather('manifest'))
    require(n == manifest['incident_count'] and manifest['commit']==DOC_REV, 'manifest')
    require(col['date']['nan_count']==0, 'missing dates')
    doc = gather('dictionary')
    require('Provenance aliases' in doc and 'Known Exploited Vulnerabilities' in doc
            and 'YYYY-MM-DD' in doc, 'date/KEV interpretation')
    card = gather('schema').split('  features:\n')[1].split('  splits:\n')[0]
    fields = re.findall(r'^    - name: (\w+)$', card, re.M)
    require({'first_seen','last_seen','added','updated','source_status'} <= set(fields),
            'catalog schema')
    sample['catalog'] = dict(n=n, version=manifest['version'], columns=sorted(fields),
                             date_lengths=col['date']['histogram'],
                             quality=col['quality_tier']['frequencies'],
                             kev=col['exploited_in_wild']['frequencies'],
                             missing_kev=col['exploited_in_wild']['nan_count'])
    return sample


def classify(sample):
    out = {}
    for name in LEDGERS:
        d = sample[name]
        require(set(d['columns'])==set(LEDGERS[name].split()), 'unexpected field')
        require(sum(d['per_day'])==sum(d['literal_timestamp_groups'])==d['n'], 'count')
        out[name] = dict(n=d['n'], days=len(d['per_day']),
                         rows_sharing_day=sum(x for x in d['per_day'] if x > 1),
                         rows_sharing_literal_timestamp=sum(
                             x for x in d['literal_timestamp_groups'] if x > 1),
                         minute_precision=d['minute_precision'], classes=d['classes'],
                         links=d['links'])
    train, test = (sample['gx'][s] for s in ('train','test'))
    for split in (train, test):
        require(sum(split['stages'].values())==sum(split['labels'].values())==split['n'],
                'incomplete GX categories')
        require(set(split['columns'])==set('id text label sub_labels stage model at'.split()),
                'GX schema')
    out['gx'] = dict(cleaned=train['n']+test['n'], test=test['n'],
                     common_stage_rows=sum(v for k,v in test['stages'].items() if k in train['stages']),
                     train_labels_absent_in_test=sorted(set(train['labels'])-set(test['labels'])),
                     test_dates_inside_train_range=train['first'] <= test['first']
                     <= test['last'] <= train['last'])
    c = sample['catalog']
    hist = c['date_lengths']
    require(hist['bin_edges']==[4,5,6,7,8,9,10] and len(hist['hist'])==6, 'date bins')
    a,b,d,e,f,g = hist['hist']
    # Final bin [9,10] is inclusive. Only the dictionary narrows the allowed
    # widths to 4, 7 and 10. We do not infer a day for a year/month record.
    require(b==d==f==0 and a+e+g==sum(c['quality'].values())==c['n'], 'date distribution')
    require(set(c['kev'])=={'True'} and c['kev']['True']+c['missing_kev']==c['n'],
            'unreviewed KEV semantics')
    require(not {'session_id','task_id','phase','interval_start','interval_stop'} &
            set(c['columns']), 'new task fields need manual assessment')
    out['catalog'] = dict(n=c['n'], year=a, month=e, day=g, kev_present=c['kev']['True'],
                          kev_unknown=c['missing_kev'])
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--online', action='store_true', help='recheck the pinned public sources')
    args = parser.parse_args()
    saved = json.loads((HERE/'aggregates.json').read_text('utf-8'))
    if args.online:
        require(extract(fetch)==saved, 'public counts changed')
    print(json.dumps(classify(saved), sort_keys=True, indent=2))
