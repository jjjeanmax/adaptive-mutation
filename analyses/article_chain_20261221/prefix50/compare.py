"""Paired replay of earlier decisions and injected observation faults, never actions."""
from collections import Counter
import json

if __package__:
    from . import gate
else:
    import gate
from approval49 import replay, audit, independent, observer
from reservation.sink import check


def cases(records):
    service = records[1]['reply']['answer']['service']
    if not service['secondary']:
        return
    returned, used = service['secondary']
    future = records[1]['reply']['stamp'] + 1
    no_matches = dict(used)
    del no_matches['matches']
    changes = {
        'after_reply': ([returned, dict(used, used_ns=future)], future),
        'missing_matches': ([returned, no_matches], service['cut']),
        'other_hit': ([returned, dict(used, matches=['0001'])], service['cut']),
        'other_key': ([dict(returned, key_digest='a'*64), used], service['cut']),
        'other_copy': ([returned, dict(used, stored_digest='a'*64)], service['cut']),
    }
    for key, (fields, cut) in changes.items():
        updated = dict(service, cut=cut, secondary=fields)
        item = records[1]
        answer = dict(item['reply']['answer'], service=updated)
        altered = dict(item, reply=dict(item['reply'], answer=answer))
        yield key, [records[0], altered, records[2]]


def summarize():
    archive = replay.load(audit, independent.INDEX)
    stats = {'unchanged':Counter(), 'injected':{}}
    for who, arm, seed, rows, packet, frame, _ in replay.inputs(archive):
        tick = frame['tick']
        actual = gate.estimate(who, (arm,seed,rows,packet), tick)
        check(actual == frame['answer'])
        stats['unchanged'][arm] += 1
        for kind, modified in cases(rows):
            table = stats['injected'].setdefault(kind, {})
            for method in ('ledger_phase','ledger_direct'):
                window = method, seed, modified, packet
                old = observer.estimate(who, window, tick)
                new = gate.estimate(who, window, tick)
                table.setdefault(method, Counter()).update(
                    n=1, old_valid=int(old['valid']), new_valid=int(new['valid']),
                    old_proposals=int(old['selected']!='a0'),
                    new_proposals=int(new['selected']!='a0'))
    return stats


if __name__ == '__main__':
    print(json.dumps(summarize(), indent=2, sort_keys=True))
