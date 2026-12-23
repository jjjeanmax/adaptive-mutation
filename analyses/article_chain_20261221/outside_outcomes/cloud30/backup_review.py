"""After scoring, verify the sole AWS operation shared by both roles in follow-up."""
from collections import Counter, defaultdict
from datetime import datetime
import json

import cloud_check as aws
from cloud_check import require
from past_role import SNAPSHOT, read


def review(rows):
    # Rebuild the 11 / 5 day split without the fitted tables or feature stream.
    def second(event):
        return int(datetime.fromisoformat(event['eventTime']).timestamp())
    start = min(map(second, rows)) // 86400
    seen = defaultdict(list)
    later = defaultdict(list)
    for row in rows:
        t = second(row)
        key = row['eventSource'], row['eventName']
        if row['label'] in aws.ROLES:
            if t//86400 < start + 11:
                seen[key].append(row)
            else:
                later[key].append(row)
    shared = [key for key, items in later.items() if len({r['label'] for r in items}) == 2]
    require(len(later) == 77 and len(shared) == 1, 'follow-up changed')
    key, = shared
    # Public event name, not a feature added to identify an account.
    require(key[1] == 'ListBuckets', 'public incident reference mismatch')
    past, future = seen[key], later[key]

    def context(row):
        t = second(row)
        previous = [item for item in rows if item['eventSource'] == key[0]
                    and t-60 <= second(item) < t]
        return bool(previous), any('errorCode' in item for item in previous)

    earlier = Counter((item['label'], context(item)) for item in past)
    require(len(past) == 90 and all(r['label'] == aws.ROLES[0] for r in past), 'past')
    # 'errorCode' of the current event is for interpretation after scoring only.
    groups = Counter((aws.ROLES.index(r['label']), context(r), 'errorCode' in r)
                     for r in future)
    result = []
    for (role, history, denied), count in sorted(groups.items()):
        train = [earlier[name, history] for name in aws.ROLES]
        result.append([role, list(history), denied, count, train])
    require(result == [[0, [False, False], False, 3, [57, 0]],
                       [1, [False, False], True, 2, [57, 0]],
                       [1, [True, True], True, 1, [19, 0]]], 'history changed')
    check = json.loads(SNAPSHOT.read_text(encoding='utf-8'))['after_scoring']
    require(check['mixed_in_test'] == 1 and check['mixed_both_periods'] == 0,
            'different populations')
    times = [[second(r) for r in future if r['label'] == role] for role in aws.ROLES]
    require(min(abs(t-u) for t in times[0] for u in times[1]) == check['min_gap_seconds'],
            'clock disagreement')
    return result


if __name__ == '__main__':
    print(json.dumps(review(read(aws.URL, aws.SIZE, aws.SHA256))))
