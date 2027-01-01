"""Retrospective task stops in 316 and 316C. Read two fixed files, report totals only."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import stat
from statistics import median
from struct import Struct

HERE = Path(__file__).absolute().parent
PINS = {  # The same two registers as capture385.py.
    '316': '1fddb342c477addef3124ac4e55f732289f54e80f43a962ed9a0f4dc5a161d23',
    '316c': '3bc45e1c9fc36d20b3a14c63485c00faf453ed35c1fae4547218ffcd1f569904',
}
LIMIT = 250_000_000
PACKET = Struct('<8B4H')


def check(ok):
    if not ok:
        raise ValueError('inconsistent clock, record or binding')


def read(name):
    file = HERE / ('records'+name+'.json')
    for p in (*reversed(file.parents), file):
        check(not p.is_symlink() and not getattr(p.lstat(), 'st_file_attributes', 0)
              & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    raw = file.read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest() == PINS[name])
    rows = json.loads(raw)['rows']
    check(len(rows) == 24)
    return rows


def decision(name, call, arm):
    # 316 uses us_shift_context (fit315.ARMS[2] + four base codes).
    # In 316C each entry is [classification, confidence].
    pair = call['answer']
    check(len(pair) == 2)
    return PACKET.unpack(bytes.fromhex(pair[arm]))[6] if name == '316' else pair[arm][0]


def summarize(name):
    count, late = Counter(), Counter()
    delays = []
    for row in read(name):
        stop, ref = row['stop'], row['ref']
        jobs = row['episodes']
        peer, = row['background']
        check(ref[0][1] == 0 and all(t < u and q != r for (t,q),(u,r) in zip(ref,ref[1:])))
        for lane, series in enumerate(([peer], jobs)):
            end = row['origin']
            local = iter((at,status) for at,role,status in row['checks'] if role == lane)
            for job in series:
                check(end < job['start'] <= job['leaving'] <= job['resume'] <= job['registered'])
                check(job['retired'] == 6)
                last = job['start']
                for c in job['calls']:
                    at, status = next(local)
                    check(last < c['enter'] <= c['ready'] < c['send'] <= at <= c['receipt']
                          <= job['leaving'] and status == c['status'])
                    last = c['receipt']
                end = job['registered']
            check(next(local,None) is None)
        matched = set()
        for i,(t,q) in enumerate(ref):
            if not i or q or t >= stop:
                continue
            # Locate the same generation by lifetime, never by the neighbour's activity.
            j, = [k for k,job in enumerate(jobs) if job['start'] < t < job['leaving']]
            check(j not in matched)
            matched.add(j)
            job = jobs[j]
            u = job['registered']
            end = min(stop, ref[i+1][0] if i+1 < len(ref) else stop)
            due = min(end, t+LIMIT)
            count.update(stops=1, on_time=int(t < u < due), short=int(stop < t+LIMIT))
            delays.append(u-t)
            nxt = jobs[j+1] if j+1 < len(jobs) else None
            if nxt and nxt['start'] < stop:
                check(u < nxt['start'])
                count['next_job'] += 1
                count['next_job_no_call'] += int(not nxt['calls'])
                if nxt['calls'] and nxt['calls'][0]['enter'] < stop:
                    first = nxt['calls'][0]
                    check(first['verb'] == 0)
                    count['next_GET'] += 1
                    count['GET_before_due'] += int(first['enter'] < due)
            count['peer_alive'] += int(peer['start'] < u < peer['leaving'])
            calls = peer['calls']
            active = [c for c in calls if c['send'] < u < c['receipt']]
            check(len(active) <= 1)
            count['overlap'] += len(active)
            count['peer_future'] += int(any(u < c['enter'] < stop for c in calls))
            count['peer_soon'] += int(any(u < c['enter'] < due for c in calls))
            previous = job['calls'][-1]
            check(previous['receipt'] < t)
            count['call_in_final_phase'] += int(previous['enter'] >= ref[i-1][0])
            for arm, kind in enumerate(('keep','fresh')):
                value = decision(name,previous,arm)
                check(value in range(7))
                count[f'{kind}_q{value}'] += 1
                count[kind+'_right'] += int(value == ref[i-1][1])
                count[kind+'_recent_active'] += int(0 < value < 6 and t-previous['ready'] < LIMIT)
                for c in active:
                    count[f'{kind}_peer_q{decision(name,c,arm)}'] += 1
                    count[kind+'_overlap_right'] += int(value == ref[i-1][1])
                    count[kind+'_both_right'] += int(value == ref[i-1][1] and decision(name,c,arm) == 0)
            for c in job['calls']:
                if 'posted' in c:
                    check(c['receipt'] <= c['alarm'] <= c['posted'] < job['leaving'])
                    if c['posted'] < t:
                        check(c is not previous)
                        continue
                    check(c is previous and c['alarm'] >= t)
                    late['n'] += 1
                    for arm, kind in enumerate(('keep','fresh')):
                        late[f'{kind}_q{c["post"][arm][0]}'] += 1
                    late['to_post_ns'] += c['posted']-t
                    late['to_leave_ns'] += job['leaving']-t
                    late['to_retire_ns'] += u-t
        check(matched == {j for j,job in enumerate(jobs) if job['registered'] < stop})
    return dict(counts=count, late_publications=late,
                elapsed_ns=[min(delays),median(delays),max(delays)])


if __name__ == '__main__':
    print(json.dumps({name:summarize(name) for name in PINS}, indent=2, sort_keys=True))
