"""Local grant owner for the restart trial. Only reads this run's temp directory."""
import json
import os
from pathlib import Path
import sys
from time import perf_counter_ns as now


def main():
    start = now()
    mode, directory = sys.argv[1:]
    root = Path(directory)
    paths = [root / f'{k}.json' for k in range(24)]
    if mode == 'open':
        values = json.loads(input())
        for path, grant in zip(paths, values, strict=True):
            with path.open('x', encoding='utf-8') as f:
                json.dump(grant, f)
                f.flush()
                os.fsync(f.fileno())
        print(json.dumps([os.getpid(), start, now(), values]), flush=True)
        if input() != 'stop':
            raise ValueError('invalid lifecycle')
    elif mode == 'recover':
        values = []
        for path in paths:
            try:
                values.append(json.loads(path.read_bytes()))
            except (OSError, ValueError):
                values.append(None)
        print(json.dumps([os.getpid(), start, now(), values]))
    else:
        raise ValueError('unsupported mode')


if __name__ == '__main__':
    main()
