"""Passive replay of public status timestamps. Retain neither prose nor identifiers."""
from datetime import datetime
from hashlib import sha256
import json
from statistics import median
import sys
from urllib.request import urlopen


URL = 'https://status.heroku.com/api/v4/incidents/2413'
SHA = 'edf91a4dcec8ccbf6e991faf8050037754ef61901544ac0d8815368ac0bc15a8'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def stamp(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def elapsed(start, stop):
    delta = stop - start
    check(delta.microseconds % 1000 == 0, 'millisecond resolution')
    return (86400 * delta.days + delta.seconds) * 1000 + delta.microseconds // 1000


def verify():
    with urlopen(URL, timeout=20) as response:
        check(response.status == 200 and response.geturl() == URL, 'source')
        raw = response.read(100_000)
    check(sha256(raw).hexdigest() == SHA, 'public snapshot changed, review before replay')
    data = json.loads(raw)
    posts = sorted(data['updates'], key=lambda x: stamp(x['created_at']))
    check(data['id'] == 2413 and len(posts) == len({x['id'] for x in posts}) == 28
          and all(x['incident_id'] == data['id'] for x in posts), 'membership')
    created = [stamp(x['created_at']) for x in posts]
    edited = [stamp(x['updated_at']) for x in posts]
    check(all(a < b for a,b in zip(created, created[1:])), 'ordering')
    lags = [elapsed(a,b) for a,b in zip(created,edited)]
    check((min(lags),median(lags),max(lags)) == (1047,3980,59954922), 'revisions')
    check(sum(v > 250 for v in lags) == 28 and sum(v > 60_000 for v in lags) == 8,
          'revision windows')
    check('remaining' in posts[3]['contents'] and 'as soon as it is completed' in posts[3]['contents']
          and 'At 5:00 p.m. PT on April 16, 2022, Salesforce completed' in posts[4]['contents'],
          'progress and completion reports')
    # Pacific daylight time in April. Clock precision of the reported action is a minute.
    action = stamp('2022-04-16T17:00:00-07:00')
    check(action < created[3] < edited[3] < created[4], 'retrospective order')
    timing = [elapsed(action,created[i]) for i in (3,4)]
    check(timing == [5276511,7193070] and elapsed(created[3],created[4]) == 1916559,
          'action to reports')
    closed = stamp(data['resolved_at'])
    check('is re-enabled' in posts[25]['contents'] and 'May 25, 2022' in posts[26]['contents']
          and posts[26]['update_type'] == data['state'] == 'resolved'
          and posts[27]['update_type'] == 'follow-up' and data['resolved'] is False,
          'different status fields')
    check(closed == created[26] and elapsed(created[0],closed) == 1000*data['duration']
          and elapsed(created[0],stamp(data['created_at'])) == 737, 'duration')
    check(elapsed(created[25],closed) == 532778820 and elapsed(closed,created[27]) == 1187364100,
          'public restoration and follow-up')
    check(sum(t <= closed for t in created) == 27 and sum(t <= closed for t in edited) == 26
          and elapsed(closed,edited[26]) == 165032, 'as-of closure')
    print('479 Heroku. 28 updates, 8 lags over 60 s. Action to posts (ms)', timing,
          'At closure 27 created, 26 with latest update already recorded.')


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--verify']), 'usage: external479.py --verify')
    verify()
