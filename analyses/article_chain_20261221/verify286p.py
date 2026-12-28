"""Audit aggregate controls without re-running the model or reading the archive."""
import hashlib
import json
from pathlib import Path
from collections import Counter

DIGEST = '5dc687598ab13324d7eec47782baa44b6e8a8b5eebee50d06a19047f50b07f16'


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate replay')


def verify():
    path = Path(__file__).with_name('score286p.json')
    raw = path.read_bytes().replace(b'\r\n',b'\n')
    check(hashlib.sha256(raw).hexdigest()==DIGEST)
    data = json.loads(raw)
    groups = data['groups']
    check(sum(v['events'] for v in groups.values())==1080)
    check(sum(v['tasks'] for v in groups.values())==288)
    for k, count in (('routine',144),('ongoing',27),('completed',0)):
        v = groups[k]
        check(v['guard_single']==v['old_q0']==v['old_single']==count)
        check(v['tail_events']==v['after_request']==v['after_effective_if_single']==0)
        check(v['guard_lost']==v['tick_lost']==0)
    diagnostics = {}
    seen = {}
    by_slot = [Counter() for _ in range(4)]
    for row in data['routine_boundaries']:
        key = slot, offset = row['slot'], row['offset']
        check(row['old_q0']==row['old_single']==1)
        check(row['guard_lost']==int(offset is not None and offset>=0))
        check(row['tick_lost']==int(offset is not None and offset>=slot*50_000_000))
        if key in seen:
            check(seen[key]==row)
            continue
        seen[key] = row
        by_slot[slot].update(n=1, old=row['old_q0'], withheld=row['guard_lost'],
                             tick_only=row['tick_lost'])
    diagnostics['distinct_per_slot'] = by_slot
    diagnostics['distinct'] = sum(by_slot,Counter())
    check(diagnostics['distinct'] == dict(n=29,old=29,withheld=21,tick_only=12))
    check(len(data['routine_boundaries'])==32)
    return diagnostics


if __name__ == '__main__':
    print(json.dumps(verify(),sort_keys=True))
