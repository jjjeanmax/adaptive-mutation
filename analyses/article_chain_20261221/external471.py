"""Verify event order from four public reports. No network identifiers, log rows or files."""
import argparse
import hashlib
from html.parser import HTMLParser
import json
import re
from urllib.request import HTTPRedirectHandler, Request, build_opener


URLS = {
    'azure': 'https://azure.status.microsoft/en-us/status/history/?trackingid=KTY1-HW8',
    'client': 'https://web-performance.ch/news/azure-outage-on-july-30th-2024/',
    'status': 'https://cdn.status.page/incident/556777',
    'github': 'https://blog.github.com/news-insights/company-news/ddos-incident-report/',
}
HASH = {
    'azure': '0a49ab114d56b3f52ada6c27e45ff3590a6661888f66215196b31f6ad0c1ffe5',
    'client': '6a2a4286f3a03d753409202c1f688bdc745814eb0f31496287bef0670f6d1eb4',
    'status': 'f4e3b48c859d0d0a3a64ae9108e30e2e7a7b3693e5ead844f492045da5ec0609',
    'github': 'eef9b9506a97819201542e00c55c38a2d5e510ff809c911c4cf02f0e8670e22a',
}
REFERENCE = {
    'azure': [60, 2, 86, 133, 345], 'client': [21, 112, 0, 345],
    'status': [17, 74, 299], 'github': [0, 5, 4, 30],
}
STAMP = r'(\d{1,2}:\d\d)'
EVENT = STAMP + r' UTC on 30 July 2024 \u2013 '
UPDATE = r'July 30, ' + STAMP + r'am EDT '
RULES = {
    'azure': [
        r'Between ' + STAMP + ' and ' + STAMP + r' UTC, a [^.]{1,70}DDoS attack occurred',
        EVENT + 'Impact started',
        EVENT + 'Our Azure Portal team detected initial service degradation',
        EVENT + 'Communications were published',
        EVENT + 'The changes to reroute traffic successfully mitigated most of the impact',
        EVENT + 'Customer impact mitigated, as we confirmed availability',
        r'the DDoS attack was merely a trigger event',
        r'These control plane failures were not caused or related to the initial DDoS trigger event',
    ],
    'client': [
        r'Tracking ID: KTY1-HW8 Disruptions started at ' + STAMP + r' UTC or ' + STAMP + r' CEST based on my monitoring',
        'Recovery ' + STAMP + ' CEST I can now access',
        'my services have been steadily available since ' + STAMP,
    ],
    'status': [
        UPDATE + r'StatusCast engineers were alerted earlier',
        UPDATE + r'Access to status pages has remained stable',
        r'Microsoft Azure, has alerted us via their status page',
        r'UTC on 30 July 2024, a subset of customers',
    ],
    'github': [
        r'February 28, 2018 GitHub\.com was unavailable from ' + STAMP + ' to ' + STAMP + ' UTC',
        r'At ' + STAMP + ' UTC our network monitoring system detected an anomaly',
        r'At ' + STAMP + ' UTC the command was initiated',
        r'indicated a full recovery at ' + STAMP + ' UTC',
        r'there was a second [^.]{1,35}spike a little after ' + STAMP + r' UTC\. This graph provided by Akamai',
    ],
}


def check(condition):
    if not condition:
        raise ValueError('inconsistent observation, date or source')


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.t, self.skip = [], 0

    def handle_data(self, data):
        if not self.skip and data.strip():
            self.t.append(data.strip())

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style', 'svg', 'noscript', 'code', 'pre'):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'svg', 'noscript', 'code', 'pre'):
            self.skip -= 1


class Fixed(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read(key):
    url = URLS[key]
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 (research; report verification)'})
    with build_opener(Fixed()).open(req, timeout=20) as f:
        check(f.geturl() == url and f.info().get_content_type() == 'text/html')
        data = f.read(2_000_001)
    check(len(data) <= 2_000_000)
    p = Text()
    p.feed(data.decode('utf-8'))
    p.close()
    return ' '.join(' '.join(p.t).split())


def observation(key, text):
    marks, digest = [], hashlib.sha256()
    for pattern in RULES[key]:
        result = list(re.finditer(pattern, text))
        if len(result) != 1:
            raise ValueError(f'{key}: expected one occurrence of field {pattern!r}')
        digest.update((result[0][0] + '\n').encode())
        for stamp in result[0].groups():
            hour, minute = map(int, stamp.split(':'))
            check(0 <= hour < 24 and 0 <= minute < 60)
            marks.append(hour * 60 + minute)
    return marks, digest.hexdigest()


def measure(values):
    begin, end, loss, noticed, posted, partial, resolved = values['azure']
    service, local, recovered, confirmed = values['client']
    notice, stable = values['status']
    down, intermittent, alarm, command, full, later = values['github']
    check(local - service == 120 and recovered == confirmed)  # CEST
    recovered -= 120
    check(0 < notice < stable < 720)  # morning EDT
    notice += 240
    stable += 240
    check(begin < end < loss < noticed < service < posted < notice < partial < stable < resolved)
    check(partial == recovered)
    check(down == alarm < command == intermittent < full < later)
    return {
        'azure': [loss - end, noticed - loss, posted - noticed, partial - loss, resolved - partial],
        'client': [service - loss, recovered - service, recovered - partial, resolved - recovered],
        'status': [notice - posted, stable - notice, resolved - stable],
        'github': [alarm - down, command - alarm, full - command, later - full],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    values = {}
    for key in URLS:
        values[key], digest = observation(key, read(key))
        if args.verify:
            check(digest == HASH[key])
        print(key, digest)
    result = measure(values)
    if args.verify:
        check(result == REFERENCE)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
