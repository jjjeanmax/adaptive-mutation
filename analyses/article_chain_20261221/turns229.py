"""Audit event time, silent prefixes and explicit ends in 47 published coding turns.

Run with a local dataset snapshot directory or --public (read in memory).
Never output or persist raw events. All times are source stamps, not receipt
times. The unit is a single Codex turn. No incident labels are inferred.
"""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
from statistics import median
from urllib.request import urlopen


DATA = 'mucahitrtn/repro-agent-traces-claude-codex'
REV = 'cecb3bb6654e925076fc01a0a375c70149eaa311'
PATHS = 'aa9c473ede16c9b70b36e907763146fd395920f1bfb318904dea5e3d7c558c0b'
FILES = 'ebf170e8d41078ddc4d9c3e64528666c53ab00c96f83d4be8dbfc83bab11a088'
LIMIT = 250
KINDS = ('function_call', 'custom_tool_call')


def check(ok):
    if not ok:
        raise ValueError('Unexpected archive or event structure')


def snapshot(root):
    pattern = '*/codex/rollout-*.jsonl'
    if root is None:
        with urlopen(f'https://huggingface.co/api/datasets/{DATA}/revision/{REV}', timeout=30) as resp:
            info = json.load(resp)
        check(info['sha'] == REV)
        names = sorted(f['rfilename'] for f in info['siblings']
                       if PurePosixPath(f['rfilename']).match(pattern))

        def fetch(name):
            with urlopen(f'https://huggingface.co/datasets/{DATA}/resolve/{REV}/{name}',
                         timeout=30) as resp:
                return resp.read()
    else:
        names = sorted(p.relative_to(root).as_posix() for p in root.glob(pattern))
        fetch = lambda name: (root / name).read_bytes()
    check(len(names) == 47 and sha256('\n'.join(names).encode()).hexdigest() == PATHS)
    with ThreadPoolExecutor(max_workers=4) as pool:
        blobs = list(pool.map(fetch, names))
    digests = ''.join(sha256(blob).hexdigest() for blob in blobs)
    check(sha256(digests.encode()).hexdigest() == FILES)
    return blobs


def parse(blob):
    # The archive has exactly one start and one end per file. Tool events
    # without turn IDs may only be linked inside this validated interval.
    times, calls, outputs = [], [], []
    call_rows, output_rows = [], []
    ids = set()
    pending = None
    session = turn = stop = None
    for i, line in enumerate(blob.splitlines()):
        row = json.loads(line)
        kind, payload = row['type'], row['payload']
        t = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
        check(t.tzinfo is not None and (not times or t >= prev))
        if not times:
            origin = t
        prev = t
        diff = t - origin
        check(diff.microseconds % 1000 == 0)
        times.append((diff.days * 86400 + diff.seconds) * 1000 + diff.microseconds // 1000)
        typ = payload.get('type')
        check(stop is None)
        if kind == 'session_meta':
            check(i == 0 and payload['id'])
            session = payload['id']
        elif kind == 'event_msg' and typ == 'task_started':
            check(i == 1 and session and payload['turn_id'])
            turn = payload['turn_id']
        else:
            check(turn)
        for key in ('thread_id', 'session_id'):
            check(payload.get(key, session) == session)
        check(payload.get('turn_id', turn) == turn)
        if kind == 'event_msg' and typ == 'task_complete':
            check(payload['turn_id'] == turn and pending is None)
            stop = payload
        if kind != 'response_item':
            continue
        if typ in KINDS:
            cid = payload['call_id']
            check(pending is None and cid and cid not in ids)
            ids.add(cid)
            pending = (typ + '_output', cid)
            calls.append(times[-1])
            call_rows.append(i)
        elif typ in ('function_call_output', 'custom_tool_call_output'):
            check(pending == (typ, payload['call_id']))
            pending = None
            outputs.append(times[-1])
            output_rows.append(i)
    check(stop and len(calls) == len(outputs))
    span = times[-1] - times[1]
    # One value per non-final call result. No event of any type was
    # logged during this gap. Count each gap only once, regardless of
    # the number of 250 ms windows that would fit into it.
    silent = [[times[j] - times[j-1] for j in range(a+1, b+1)]
              for a,b in zip(output_rows, call_rows[1:])]
    return dict(session=session, turn=turn, error=bool(stop.get('error')),
                n=len(times), calls=len(calls), ties=sum(a == b for a,b in zip(times,times[1:])),
                duration=span, offset=span-stop['duration_ms'],
                final_call=times[-1]-calls[-1] if calls else None,
                final_output=times[-1]-outputs[-1] if outputs else None,
                # Consecutive requests and idle gaps following completed work
                # are different. The first includes tool execution time.
                next_request=[b-a for a,b in zip(calls,calls[1:])],
                after_output=[b-a for a,b in zip(outputs,calls[1:])],
                silent_gaps=[g for gaps in silent for g in gaps],
                max_silence_per_pair=[max(gaps) for gaps in silent],
                silence_to_call=[gaps[-1] for gaps in silent],
                first_call=calls[0]-times[1] if calls else None)


def describe(values):
    return dict(n=len(values), min=min(values), median=median(values), max=max(values),
                above=sum(v > LIMIT for v in values), equal=values.count(LIMIT))


def audit(blobs):
    turns = [parse(b) for b in blobs]
    n = len(turns)
    check(n == len({x['turn'] for x in turns}) == len({x['session'] for x in turns}))
    check(n == 47 and sum(x['n'] for x in turns) == 10904)
    totals = dict(turns=n, events=sum(x['n'] for x in turns),
                  ties=sum(x['ties'] for x in turns), terminal_error=sum(x['error'] for x in turns),
                  calls_with_output=sum(x['calls'] for x in turns),
                  zero_calls=sum(x['calls'] == 0 for x in turns))
    values = {k: describe([x[k] for x in turns if x[k] is not None])
              for k in ('duration', 'offset', 'first_call', 'final_call', 'final_output')}
    for k in ('next_request', 'after_output', 'max_silence_per_pair', 'silence_to_call', 'silent_gaps'):
        gaps = [v for x in turns for v in x[k]]
        if k != 'silent_gaps':
            check(len(gaps) == totals['calls_with_output'] - n + totals['zero_calls'])
        values[k] = dict(**describe(gaps), turns_with_pair=sum(bool(x[k]) for x in turns),
                         turns_above=sum(any(v > LIMIT for v in x[k]) for x in turns))
    return dict(dataset=DATA, revision=REV, paths_sha256=PATHS, combined_sha256=FILES,
                totals=totals, strict_above_ms=LIMIT, gaps_ms=values, phase_labels=None,
                delivery_times=None, corporate_incidents=None)


def main():
    parser = ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--root', type=Path, help='local snapshot of pinned revision')
    source.add_argument('--public', action='store_true', help='read pinned public source in memory')
    parser.add_argument('--write', action='store_true', help='create aggregate file once')
    args = parser.parse_args()
    result = audit(snapshot(args.root))
    path = Path(__file__).with_suffix('.json')
    if args.write:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
    check(result == json.loads(path.read_bytes()))
    print(sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
