"""Reconcile BPIC 2013 incident events and audit changes of support teams.

The two files are different representations of the same VINST log. All
values stay in memory. Individual identities and case keys are never printed.
"""
import argparse
from collections import Counter
import csv
from datetime import datetime
from gzip import decompress
from hashlib import sha256
from io import BytesIO, StringIO
import json
from urllib.request import urlopen
from xml.etree import ElementTree
from zipfile import ZipFile


ROOT = 'https://ais.win.tue.nl/bpi/2013/'
XES = 'bpi_challenge_2013_incidents.xes.gz'
ZIP = 'csv_files.zip'
MEMBER = 'VINST cases incidents.csv'
PINS = {
    XES: '6ec2136c607648608655802486df97a866f351668751b7ecbca51e1f8715d522',
    ZIP: '9178d6fef390c2391a6f3096d682d50f2f2f58b9ac99b673ede1356e95f85800',
    MEMBER: '8d28fe4edbe0f9a53e4f085016ad535b7ea5c2294b74253d147cc5da65f737c4',
}
AGGREGATE = 'aed2888cbf4307ab730b7d5a3c7dfbc6691a7bc867610896ec7ebe40357fc11b'
WAIT = {'Wait', 'Wait - User', 'Wait - Implementation', 'Wait - Vendor', 'Wait - Customer'}
LABELS = {(False,False):'tn', (True,False):'fp', (False,True):'fn', (True,True):'tp'}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(name):
    with urlopen(ROOT+name, timeout=40) as response:
        require(response.status == 200 and response.geturl() == ROOT+name, 'source')
        data = response.read(2_000_000)
    require(sha256(data).hexdigest() == PINS[name], 'compressed input digest')
    return data


def original():
    with ZipFile(BytesIO(fetch(ZIP))) as bundle:
        require(bundle.getinfo(MEMBER).file_size == 7269147, 'CSV size')
        data = bundle.read(MEMBER)
    require(sha256(data).hexdigest() == PINS[MEMBER], 'CSV digest')
    rows = csv.DictReader(StringIO(data.decode('cp1252')), delimiter=';')
    for row in rows:
        yield (row['SR Number'], datetime.fromisoformat(row['Change Date+Time']),
               row['Status'], row['Sub Status'], row['Owner First Name'], row['Involved ST'])


def export():
    root = ElementTree.fromstring(decompress(fetch(XES)))
    seen = set()
    for trace in root.findall('{*}trace'):
        case = trace.find("{*}string[@key='concept:name']").get('value')
        require(case and case not in seen, 'trace identity')
        seen.add(case)
        for event in trace.findall('{*}event'):
            row = {e.attrib['key']:e.attrib['value'] for e in event}
            yield (case, datetime.fromisoformat(row['time:timestamp']), row['concept:name'],
                   row['lifecycle:transition'], row['org:resource'], row['org:group'])


def aggregate():
    pairs = {'wait': Counter(), 'no_wait': Counter()}
    cases = events = started = with_pair = 0
    last_case = last = None
    for item, other in zip(original(), export(), strict=True):
        require(item == other, 'CSV and XES correspondence')
        case, time, status, sub, owner, group = item
        events += 1
        if case != last_case:
            cases += 1
            last_case, last = case, None
            waiting = False
            first_pair = True
        if sub in WAIT:
            waiting = True
        if sub != 'In Progress':
            continue
        require(status == 'Accepted' and time.utcoffset() is not None, 'in progress')
        started += 1
        if last is not None:
            t, person, team = last
            require(t < time, 'pair chronology')
            bucket = pairs['wait' if waiting else 'no_wait']
            if first_pair:
                with_pair += 1
                first_pair = False
            if any(v in ('', '-') for v in (person,owner,team,group)):
                bucket['missing'] += 1
            else:
                bucket[LABELS[person != owner,team != group]] += 1
        # A missing endpoint breaks BOTH adjacent pairs. Never bridge the gap.
        last, waiting = (time,owner,group), False
    require((cases,events,started,with_pair) == (7554,65533,30239,7109), 'coverage')
    pairs['all'] = pairs['wait'] + pairs['no_wait']
    for tag, expected in [('wait',(1768,987,48,1002,7)), ('no_wait',(7646,3674,312,7238,21)),
                          ('all',(9414,4661,360,8240,28))]:
        r = pairs[tag]
        require(tuple(r[k] for k in ('tn','fp','fn','tp','missing')) == expected, tag)
        r['n'] = r['tn']+r['fp']+r['fn']+r['tp']
        r['errors'] = r['fp']+r['fn']
    require(pairs['all']['n'] + pairs['all']['missing'] == 22703, 'all pairs')
    return dict(cases=cases, events=events, in_progress=started, cases_with_pair=with_pair,
                pairs=pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', required=True)
    parser.parse_args()
    result = json.dumps(aggregate(), sort_keys=True, separators=(',',':'))
    digest = sha256(result.encode()).hexdigest()
    require(digest == AGGREGATE, 'aggregate digest')
    print(result)
    print('SHA256', digest)


if __name__ == '__main__':
    main()
