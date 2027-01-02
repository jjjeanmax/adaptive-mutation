"""Reconcile two public Sophos incident timelines. No local or endpoint data.

Only the HTML reports are fetched. Tables remain in memory. Reported
timestamps describe incident events, not arrival at an estimator.
"""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
from html import unescape
import json
import re
from urllib.request import Request, urlopen


ROOT = 'https://www.sophos.com/en-us/trust/root-cause-analyses/inc-2026-'
PINS = {
    '001': '107a9ae99c17357609c3d801d1d99698bf3c9be501e6b21a9b9a9e63dcaabf4e',
    '002': '098d0756ea8a8840d9959fb18773955dabdc0f6359b63a6b869b7c080325643d',
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def plain(text):
    return ' '.join(unescape(re.sub(r'<[^>]+>', '', text)).split())


def read_report(suffix):
    url = ROOT + suffix
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 (compatible; public research, no scripts)',
                                'Accept': 'text/html'})
    with urlopen(req, timeout=30) as reply:
        require(reply.status == 200 and reply.geturl() == url and
                reply.headers.get_content_type() == 'text/html', 'public report')
        html = reply.read(2_000_000).decode('utf-8')
    tables = re.findall(r'<table\b[^>]*>(.*?)</table>', html, re.S)
    require(len(tables) == 1, 'timeline count')
    rows = [[plain(cell) for cell in re.findall(r'<t[dh]\b[^>]*>(.*?)</t[dh]>', row, re.S)]
            for row in re.findall(r'<tr\b[^>]*>(.*?)</tr>', tables[0], re.S)]
    require(rows[0] == ['Time (UTC)', 'Event', 'Actor'], 'schema')
    encoded = json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode()
    require(sha256(encoded).hexdigest() == PINS[suffix], 'timeline changed')
    impact = plain(html.split('<h2>Impact</h2>')[1].split('<h2>Timeline</h2>')[0])
    return rows[1:], impact


def precision(stamp):
    if '~' in stamp:
        return 'approximate'
    if re.search(r'\d\d:\d\d–\d\d:\d\d', stamp):
        return 'time_range'
    if re.search(r'\d\d:\d\d:\d\d', stamp):
        return 'second'
    if re.search(r'\d\d:\d\d', stamp):
        return 'minute'
    return 'no_clock'


def check():
    a, _ = read_report('001')
    b, impact = read_report('002')
    counts = [Counter(precision(s) for s, _, _ in rows) for rows in (a,b)]
    require(counts == [Counter(minute=3, approximate=3, time_range=2, no_clock=3),
                       Counter(second=4, minute=3, no_clock=8)], 'precision groups')
    require(a[3][0] == a[4][0] and a[4][2].startswith('Sophos MDR') and
            'isolated' in a[6][1] and 'sessions' in a[7][1], '001 events')
    start, stop = re.findall(r'\d\d:\d\d', a[4][0])
    width = datetime.strptime(stop, '%H:%M') - datetime.strptime(start, '%H:%M')
    require(width.total_seconds() == 120, 'shared printed interval')
    require('partner reported' in b[6][1] and 'not reporting' in b[6][1] and
            'sessions were revoked' in b[7][1] and b[7][0] == b[8][0] and
            'survived the session revocation' in b[8][1] and b[8][2] == 'Undetermined'
            and 'rebooted' in b[9][1] and 'authorization was revoked' in b[11][1],
            '002 distinct lifecycle records')
    pattern = r'(\d+) read requests against two internal (?:Sophos )?source code repositories'
    reported = re.findall(pattern, impact)
    require(reported == re.findall(pattern, b[8][1]) == ['27'] and
            'treated as unauthorized' in impact and 'no further use of it was observed' in impact,
            '002 single aggregate repeated in two sections')
    # Avoid a locale-dependent English month name in the Windows environment.
    alert, reboot, revocation = [datetime.strptime(b[j][0].replace(' Sep ', ' 09 '),
                                                  '%d %m %Y %H:%M') for j in (6,9,11)]
    minutes = [int((end-alert).total_seconds()//60) for end in (reboot, revocation)]
    require(minutes == [268,1515], '002 printed time differences')
    return dict(rows=[len(a),len(b)], precision=counts, shared_interval_minutes=2,
                reported_read_requests=int(reported[0]), repositories=2,
                alert_to_reboot_minutes=minutes[0], alert_to_grant_revocation_minutes=minutes[1])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(check(), sort_keys=True))
