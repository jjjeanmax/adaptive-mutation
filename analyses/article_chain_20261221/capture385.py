"""Passive prefix replay, no live measurements or external data. See PLAN385."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_dispatch_prefix import Call, Dispatch, Closed, Retirement

PINS = {'316': '1fddb342c477addef3124ac4e55f732289f54e80f43a962ed9a0f4dc5a161d23',
        '316c': '3bc45e1c9fc36d20b3a14c63485c00faf453ed35c1fae4547218ffcd1f569904'}
CLEAN, ALL_MISSING = -1, -2
PROFILES = range(-2, 32)
LANES = ('background', 'episodes')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def series(name):
    raw = (HERE / ('records'+name+'.json')).read_bytes().replace(b'\r\n', b'\n')
    check(hashlib.sha256(raw).hexdigest() == PINS[name])
    rows = json.loads(raw)['rows']
    check(len(rows) == 24)
    return rows


def masked(index, offset):
    return offset == ALL_MISSING or (offset >= 0 and (index - offset) % 32 < 4)


def observations(name, row, session):
    """The adapter erases the tag at send, never a preparation or return."""
    stream = []
    for lane, group in enumerate(LANES):
        for version, job in enumerate(row[group], 1):
            stream.append((job['start'], 'start', lane, version))
            for serial, c in enumerate(job['calls'], 1):
                key = Call(session, lane, version, serial)
                if name == '316':
                    value = bytes.fromhex(c['answer'][0])[6]
                else:
                    value = c['answer'][1][0]
                check(0 <= value <= 6)
                mask = 63 if value == 6 else 1 << value
                stream.extend([(c['ready'], 'ready', key, c['verb'], mask),
                               (c['send'], 'send', c['verb'], key),
                               (c['receipt'], 'returned', key)])
            stream.append((job['registered'], 'finish', lane, version))
    items = sorted((i for i in stream if i[0] < row['stop']), key=lambda i:i[0])
    check(all(i[0] < j[0] for i, j in zip(items, items[1:])))
    return items


def project(stream, offset):
    rank = 0
    for event in stream:
        if event[1] == 'send':
            yield event[:3] + (None if masked(rank, offset) else event[3],)
            rank += 1
        else:
            yield event


def solve(stream, session, offset):
    engine = Dispatch(session, 2, complete=True, contained=True)
    retire = Retirement(session, 2)
    opened, issued, withdrawals = {}, [], {}
    rank = 0
    for at, kind, *args in project(stream, offset):
        if kind == 'send':
            method, tag = args
            answer = engine.send(at, method, tag)
            candidate = [key for key, op in opened.items() if op == method]
            plain = tag or (candidate[0] if len(candidate) == 1 else None)
            issued.append((at, tag, plain, *answer))
            continue
        getattr(engine, kind)(at, *args)
        if kind == 'ready':
            opened[args[0]] = args[1]
        elif kind == 'returned':
            del opened[args[0]]
        # Loss in this separate channel affects the whole snapshot. The
        # publisher retains the complete prefix regardless of packet loss.
        dropped = (kind == 'finish') if offset == ALL_MISSING else masked(rank, offset)
        rank += 1
        if dropped:
            continue
        if kind == 'finish':
            withdrawals[('direct', *args)] = at
        if kind == 'start' and args[1] > 1:
            withdrawals[('next', args[0], args[1]-1)] = at
        for lane, first, last in retire.ingest(at, engine.snapshot()):
            for version in range(first, last+1):
                withdrawals['summary', lane, version] = at
    return issued, sorted((*k, t) for k, t in withdrawals.items())


def record(name, row, session):
    stream = observations(name, row, session)
    return {str(k):solve(stream, session, k) for k in PROFILES}


def store(path, result):
    dest = HERE / path
    if dest.exists():
        check(json.loads(dest.read_bytes()) == result)
    else:
        with dest.open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, indent=1, sort_keys=True)
            f.write('\n')


def main():
    seal = {}
    for name in PINS:
        seal[name] = [digest(record(name, row, index))
                      for index,row in enumerate(series(name))]
        print(name, len(seal[name]), digest(seal[name]))
    store('seal385.json', seal)


if __name__ == '__main__':
    main()
