"""Retrospective task-to-operation linkage challenge on pinned EVE records.

The comparison point is immediately before a recorded read. There is no
measured controller latency, physical action or independent incident label here.
"""
from collections import Counter
import json
from pathlib import Path
import sys
from verify_task_link import audit, require

HERE = Path(__file__).resolve().parent


def inspect(candidate, latest, started, service, use):
    """Match a trusted, replayed receipt against the active service instance."""
    r, current = candidate['row'], latest['row']
    tick, issued, received, expiry = r['tick_ns'], candidate['issued_ns'], candidate['received_ns'], r['valid_until_ns']
    if (len(r['phases']) != 1 or expiry is None or not tick <= issued <= received < use < expiry):
        return 'no_live_singleton'
    if r['binding'] != current['binding'] or r['task_id'] != current['task_id']:
        return 'foreign_task'
    key = r['binding'][1], r['task_id']
    claim = r['operation_binding']
    if claim['status'] != 'verified':
        return 'unverified'
    for item in (started, service):
        if (item['session'], item['task']) != key:
            return 'foreign_task'
        if (item['operation'], item['version']) != (claim['operation_id'], claim['operation_version']):
            return 'retired_operation'
    if r.get('execution_evidence_id') != service['nonce']:
        return 'foreign_proof'
    if candidate != latest:
        return 'superseded'
    return 'linked'


def recount():
    calls, journal, ticks = audit.load()
    audit.score(calls, journal, ticks)
    out = {k: Counter() for k in ('self', 'parallel', 'previous_operation', 'previous_tick', 'foreign_proof')}
    by_condition = {}
    for i, (condition, _, _) in enumerate(audit.s.schedule()):
        group = ticks[i*6:(i+1)*6]
        operations = calls[22*i:22*i+22]
        events = journal[22*i:22*i+22]
        messages = [row['decisions']['serial'] for row in group]
        for j, current in enumerate(messages):
            lane, step = j % 2, int(j >= 4)
            offset = 10*int(j >= 2)
            start, proof = events[offset+lane], events[offset+lane+2]
            use = operations[offset+4+step*2+lane]
            require(start['op'] == 'begin' and proof['op'] == 'current'
                    and use['request']['op'] == 'read' and use['request']['task'] == start['task']
                    and operations[offset+lane+2]['arrived_ns'] < current['row']['tick_ns'],
                    'unexpected challenge ordering')
            at = use['sent_ns']
            result = inspect(current, current, start, proof, at)
            out['self'][result] += 1
            if result == 'linked':
                swapped = dict(proof, nonce=events[offset+3-lane]['nonce'])
                out['foreign_proof'][inspect(current, current, start, swapped, at)] += 1
            if j < 2:
                other = messages[1-j]
                require(other['received_ns'] < at, 'parallel receipt not available')
                out['parallel'][inspect(other, current, start, proof, at)] += 1
            elif j < 4:
                old = messages[lane]
                require(old['received_ns'] < at, 'previous receipt not available')
                out['previous_operation'][inspect(old, current, start, proof, at)] += 1
                by_condition.setdefault(condition, Counter())[result] += 1
            else:
                earlier = messages[j-2]
                out['previous_tick'][inspect(earlier, current, start, proof, at)] += 1
    return dict(checks=out, at_second_start=by_condition)


if __name__ == '__main__':
    data = recount()
    if sys.argv[1:] == ['--verify']:
        require(data == json.loads((HERE/'operation_use.json').read_bytes()), 'changed results')
        print('operation-use reconstruction reproduced')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
