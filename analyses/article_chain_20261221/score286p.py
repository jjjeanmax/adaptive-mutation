"""Passive replay, never alter snapshots or start the scenario."""
from collections import Counter
import json
from pathlib import Path
import sys

import pilot132 as old
import pilot286p as new
from pairs166 import cases
from prefix150 import verify
from trial157 import audit, need, read_path, sha


HERE = Path(__file__).resolve().parent
PLAN = '7f29513ec7ecc2d96b8147b6919b98a7198e988ecbf7fda309b8880ed4a381b8'
ARCHIVE = '2e0be7340b3e8786429e0d4cc3e42947c5306537d78788acbd8f4fa6a98e90ab'
LIST = '626ce8773bc96d490506782aa62fd9b5de312a8f56fbfbed4cca780f6c66648d'
DEST = HERE/'score286p.json'


def sealed(root, manifest):
    verify(manifest)
    stem = Path(root)/'stage2_trial_20261225'
    path = Path(str(stem)+'_evidence.zip')
    index = Path(str(stem)+'_SHA256SUMS.json').read_bytes()
    need(sha(path.read_bytes()) == ARCHIVE and sha(index) == LIST)
    data = read_path(path)
    need(audit(data, index) == json.loads((HERE/'trial157.json').read_bytes()))
    return data


def evaluate(packet, reply):
    prior = old.at_use(packet, reply, 0)
    guard = new.at_use(packet, reply, 0)
    tick = new.at_use(packet, reply, 0, last_tick_only=True)
    by_key = {r['task']:r for r in reply['tasks']}
    output = {}
    for task in packet['tasks']:
        k = task['task']
        row = by_key[k]
        boundary = packet['until_ns']//old.STEP*old.STEP
        stamps = [e['received_ns'] for e in task['events']]
        cut = row['request_ns']+int(row['reason']=='refreshed')*old.STEP
        active = prior[k]['label'] is not None
        tail = sum(t>=boundary for t in stamps)
        pending = sum(t>=cut for t in stamps)
        need(guard[k]['withheld'] == bool(active and pending))
        need(tick[k]['withheld'] == bool(active and tail))
        need(not guard[k]['withheld'] or guard[k]['possible'] == new.ALL)
        output[k] = Counter(tasks=1, events=len(stamps), tail_events=tail,
                            after_request=sum(t>=row['request_ns'] for t in stamps),
                            after_effective_if_single=pending if active else 0,
                            old_single=int(active), old_q0=int(row['possible']==[0]),
                            old_other=int(active and row['possible']!=[0]),
                            **{'old_'+row['reason']:1},
                            tick_lost=int(tick[k]['withheld']),
                            guard_lost=int(guard[k]['withheld']),
                            guard_single=int(guard[k]['label'] is not None))
    return output


def archive(data):
    import live96
    groups = {k:Counter() for k in ('routine', 'ongoing', 'completed')}
    n = 0
    with live96.frozen.threadpool_limits(limits=1):
        for packet, recorded, roles, running in cases(data):
            # The previously checked distinction between recipients is used
            # only for tabulation, never as an input to either estimator.
            reply = old.estimate(live96.Stream(), packet)
            need(reply == recorded)
            output = evaluate(packet, reply)
            for k, row in output.items():
                group = 'routine' if roles[k]=='A' else 'ongoing' if running else 'completed'
                groups[group].update(row)
            n += 1
    need(n==144 and [v['tasks'] for v in groups.values()] == [144,72,72])
    return groups


def line(at):
    return dict(occurred_ns=at,received_ns=at,bytes=128)


def boundary():
    """Only routine transfers. Two ticks per condition bracket the cutoff."""
    import live96
    rows = []
    step = old.STEP
    request = old.REQUEST*4
    first = [line(old.REQUEST),line(3*old.REQUEST)]
    with live96.frozen.threadpool_limits(limits=1):
        for slot in (0,1,2,3):
            floor = request+slot*step
            until = floor+step//2
            for point in (None, request-1, request, request+1, floor-1,
                          floor, floor+1, until-1):
                packet = dict(session='trialsession', until_ns=until, tasks=[
                    dict(task='routineleft1', complete=True, events=first),
                    dict(task='routineright', complete=True,
                         events=first if point is None else first+[line(point)])])
                reply = old.estimate(live96.Stream(), packet)
                report = evaluate(packet,reply)
                left, right = (report[k['task']] for k in packet['tasks'])
                need(not left['guard_lost'])
                rows.append(dict(slot=slot, offset=None if point is None else point-request,
                                 old_q0=right['old_q0'], old_single=right['old_single'],
                                 tail=right['tail_events'], tick_lost=right['tick_lost'],
                                 guard_lost=right['guard_lost']))
    return rows


def score(root, manifest):
    need(sha((HERE/'PLAN286P.md').read_bytes().replace(b'\r\n',b'\n')) == PLAN)
    data = sealed(root,manifest)
    return dict(archive=ARCHIVE, plan=PLAN, groups=archive(data),
                routine_boundaries=boundary(), phase_accuracy=None, delivery=None)


if __name__ == '__main__':
    need(len(sys.argv)==3 or len(sys.argv)==4 and sys.argv[3]=='--write')
    raw = (json.dumps(score(*sys.argv[1:3]),indent=2,sort_keys=True)+'\n').encode()
    if len(sys.argv)==4:
        with DEST.open('xb') as f:
            f.write(raw)
    need(DEST.read_bytes().replace(b'\r\n',b'\n') == raw)
    print(sha(raw))
