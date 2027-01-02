"""Verify two public operator reports. Reads JSON into RAM and prints counts only.

Neither the receipt store nor provider logs are public. This checks the
published summaries and the gateway table, without contacting any recipient.
"""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
import re
from urllib.request import Request, urlopen


PINS = {
    112500: '7baaaf69e86145147c48320bb2997f97127df3ba2267ec2d621408021c4a4642',
    210371: '2a2df19ba24bd460b943566557cb4f8d28620098500dac850e1dfc9a35333f18',
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def body(number):
    url = f'https://api.github.com/repos/openclaw/openclaw/issues/{number}'
    request = Request(url, headers={'User-Agent': 'public-history-research'})
    with urlopen(request, timeout=30) as reply:
        require(reply.status == 200 and reply.geturl() == url, 'source')
        doc = json.load(reply)
    require(doc['number'] == number and 'pull_request' not in doc, 'issue')
    text = doc['body']
    require(sha256(text.encode()).hexdigest() == PINS[number], 'changed report')
    return text


def gateway(text):
    rows = [line.strip('|').split('|') for line in text.splitlines()
            if re.match(r'^\|\s*\d{4}-\d\d-\d\d ', line)]
    stamps, keys, targets = [], set(), Counter()
    absent = 0
    for row in rows:
        require(len(row) == 5, 'table schema')
        stamp, key, observed, target, _ = map(str.strip, row)
        stamps.append(datetime.strptime(stamp, '%Y-%m-%d %H:%M:%S'))
        require(key.isdecimal() and key not in keys, 'message count')
        keys.add(key)
        absent += observed.strip('*') == 'none'
        if target.isdecimal():
            targets[target] += 1
        else:
            require(target == '(various)', 'target category')
    require(stamps == sorted(set(stamps)) and len(stamps) == absent == 7, 'gateway')
    require(sorted(targets.values()) == [1, 2, 3], 'intended grouping')
    require(len({t.date() for t in stamps}) == 2, 'local calendar')
    # One illustrative planned/resolved pair. No per-message join to the table.
    raw = text.split('```json')[1].split('```')[0]
    sample = json.loads('{' + raw + '}')['delivery']
    require(sample['resolved']['ok'] is True and
            sample['intended']['threadId'] == sample['resolved']['threadId'], 'example')
    return dict(rows=len(rows), known_target=targets.total(), groups=len(targets),
                without_topic_in_log=absent, local_days=len({t.date() for t in stamps}))


def callbacks(text):
    section = text.split('### Actual behavior')[1].split('### OpenClaw version')[0]
    require('"deliveryStatus": "delivered"' in section and
            'status: "undelivered"' in section, 'different statuses')
    status = re.findall(r'(?:api-response|callback):([a-z]+)', section)
    require(status == ['queued', 'sent', 'undelivered'], 'example sequence')
    delay = int(re.search(r'about (\d+) s after', section)[1])
    subset = int(re.search(r'(\d+) consecutive notices', section)[1])
    # Weekly counts are a statement by the operator. No individual joins.
    failed, success = map(int, re.search(
        r'held (\d+) \W*undelivered\W*63016\W*records and (\d+) \W*delivered', section).groups())
    require((delay, subset, failed, success) == (3, 7, 87, 166), 'report totals')
    return dict(example_delay_approx_s=delay, consecutive_reported=subset,
                negative=failed, positive=success, reported_total=failed+success,
                negative_percent=round(100*failed/(failed+success), 2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(dict(gateway=gateway(body(112500)), operator=callbacks(body(210371))),
                     sort_keys=True))
