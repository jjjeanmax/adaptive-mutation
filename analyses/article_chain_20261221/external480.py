"""Reconcile PyPI changelog rows with the two versions listed in PYSEC-2024-152.

Only public registry metadata and a public advisory are read. Times in
OPERATOR were transcribed from the UTC timeline in the PyPI report.
"""
from datetime import datetime, timezone
import json
import sys
from urllib.request import urlopen
import xmlrpc.client


FIRST, LAST = 25908733, 26165062
PROJECT = 'aiocpa'
ADVISORY = 'https://api.osv.dev/v1/vulns/PYSEC-2024-152'
OPERATOR = {
    '0.1.12': '20 00:46:20',
    '0.1.13': '20 18:04:41',
    '0.1.14': '20 18:50:01',
    'report': '21 16:18:46',
    'quarantine': '21 18:29:40',
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def journal():
    cursor = FIRST - 1
    selected = []
    with xmlrpc.client.ServerProxy('https://pypi.org/pypi') as pypi:
        for _ in range(8):
            batch = pypi.changelog_since_serial(cursor)
            require(batch, 'incomplete page')
            for name,version,ts,event,serial in batch:
                require(cursor < serial, 'registry order')
                cursor = serial
                if name == PROJECT:
                    if event.startswith(('add py3 file ', 'add source file ')):
                        continue
                    selected.append((version, event, ts, serial))
                if serial >= LAST:
                    require(serial == LAST, 'missing project removal')
                    return selected
    raise ValueError('incomplete observation window')


def verify():
    events = journal()
    require(events[0][3] == FIRST and len(events) == 11, 'event boundaries')
    created = {v:ts for v,e,ts,_ in events if e == 'new release'}
    require(list(created) == [f'0.1.{i}' for i in range(7,15)], 'observed versions')
    other = [(v,e,ts) for v,e,ts,_ in events if e != 'new release']
    require([(v,e) for v,e,_ in other] == [('0.1.7','remove release'),
            (None,'project quarantined'), (None,'remove project')], 'event scope')
    individual,quarantine,removed = [t for _,_,t in other]
    known = {k:int(datetime.strptime('2024-11-'+v,'%Y-%m-%d %H:%M:%S')
                   .replace(tzinfo=timezone.utc).timestamp()) for k,v in OPERATOR.items()}
    require(all(created[v] == known[v] for v in ('0.1.12','0.1.13','0.1.14'))
            and quarantine == known['quarantine'], 'operator UTC timeline')
    with urlopen(ADVISORY,timeout=20) as f:
        record = json.load(f)
    require(record['id'] == 'PYSEC-2024-152', 'advisory')
    affected = {v for entry in record['affected'] if entry['package']['name'] == PROJECT
                and entry['package']['ecosystem'] == 'PyPI' for v in entry['versions']}
    require(affected == {'0.1.13','0.1.14'}, 'reference versions')
    published = int(datetime.fromisoformat(record['published'].replace('Z','+00:00')).timestamp())
    arrivals = sorted(created[v] for v in affected)
    receipt = known['report']
    require(created['0.1.7'] < individual < arrivals[0] < arrivals[1] < receipt
            < quarantine < removed < published, 'chronology')
    active = {v for v,t in created.items() if t < quarantine} - {other[0][0]}
    require(other[0][0] not in affected and len(active) == 7 and len(active & affected) == 2,
            'window-only scope')
    before = [t-individual for t in arrivals]
    after = [receipt-t for t in arrivals]
    require(before == [4447,7167] and after == [80045,77325], 'publication offsets')
    require([quarantine-receipt,removed-quarantine,published-removed] == [7854,342903,6317],
            'report to quarantine, removal and advisory')
    print('480. Window: 8 versions, 1 prior removal, 2/7 remaining listed. '
          'Seconds from individual removal',before,'to report',after)


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--verify']), 'usage: external480.py --verify')
    verify()
