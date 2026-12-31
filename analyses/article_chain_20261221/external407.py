"""Passive replay at change closure using already collected CI metadata.

Read de-identified offsets in seconds on stdin, never content, account names,
repository names or IDs. One row per request, three incident-associated rows
then three independent approval controls. Each checks item is a triple
[start relative to close, completion relative to close, conclusion].
There are no observations of delivery time. Delays below are sensitivity
assumptions only. No inference of malicious purpose or of autonomous control.
"""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
from phase_task_completion import CompletionObserver, Task

NS = 10**9
CODES = ('success', 'failure', 'cancelled', 'skipped')


def require(x):
    if not x:
        raise ValueError('invalid metadata or result')


def replay(rows):
    require(len(rows) == 6)
    result = {}
    for index, records in enumerate(rows):
        counts = result.setdefault('incident' if index < 3 else 'comparison', Counter())
        eligible = []
        for j, (start, end, status) in enumerate(records):
            require(type(start) is int and type(end) is int and status in CODES)
            counts['checks'] += 1
            counts[status] += 1
            counts['end_after'] += end > 0
            counts['start_after'] += start > 0
            if status == 'skipped':
                counts['reversed_skipped'] += end < start
                continue
            require(start < end)
            if start >= 0:
                counts['future'] += 1
                continue
            counts['eligible'] += 1
            require(end != 0)
            counts['finished'] += end < 0
            counts['extends'] += end > 0
            if end > 0:
                counts[status+'_extends'] += 1
            # One task per check. Closing the change is not a task receipt.
            task = Task('ci', str(index), 'snapshot', 'check', 'archive', str(j))
            eligible.append((task, end))
        before = 1 - min([end for _, end in eligible] + [0])
        for delay in (0, 1, 60, 300):
            available = sorted((end + delay, task) for task, end in eligible if end+delay < 0)
            for task, end in eligible:
                receiver = CompletionObserver(task)
                for at, current in available:
                    receiver.finish(current, (before+at-delay)*NS, (before+at)*NS)
                withdrawn = receiver.review(task, 2, before*NS).status == 'completed'
                require(withdrawn == (end+delay < 0))
                counts[f'local_{delay}'] += withdrawn
                counts[f'premature_{delay}'] += withdrawn and end > 0
                counts[f'unknown_finished_{delay}'] += (not withdrawn and end < 0)
                if delay == 0:
                    counts['peer_premature'] += bool(available) and end > 0
                    counts['mistaken_peer'] += (end > 0 and bool(available) and not withdrawn)
    return result


if __name__ == '__main__':
    data = json.load(sys.stdin)
    agg = replay(data)
    if sys.argv[1:] in (['--verify'], ['--verify-all']):
        name = 'external407_all.json' if sys.argv[1:] == ['--verify-all'] else 'external407.json'
        require(json.loads((HERE/name).read_bytes()) == agg)
    else:
        require(not sys.argv[1:])
    print(json.dumps(agg, sort_keys=True))
