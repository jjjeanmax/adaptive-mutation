"""Fixed local arithmetic. One input, two independent output pipes."""
import json
import sys
import time
from time import perf_counter_ns as now


def main():
    print('ready', flush=True)
    t0 = int(sys.stdin.buffer.readline())
    blocks, arrivals = [], []
    for seq in range(1, 10):
        data = sys.stdin.buffer.read(1024)
        stamp = now()-t0
        if data != bytes(range(256))*4:
            raise ValueError('payload')
        blocks.append(data)
        arrivals.append(stamp)
        print(seq, stamp, flush=True)
    while (lag := t0 + 475_000_000 - now()) > 0:
        time.sleep(lag/1e9)
    # This is task progress, never a data packet or a phase observation.
    start = now()-t0
    values = tuple(sum(chunk) for chunk in blocks)
    marker = now()-t0
    print(len(blocks), start, marker, file=sys.stderr, flush=True)
    while (lag := t0 + 575_000_000 - now()) > 0:
        time.sleep(lag/1e9)
    compute = now()-t0
    result = sum(values) + sum(k*k for k in range(1, 65537))
    done = now()-t0
    print(json.dumps(dict(arrivals=arrivals, start=start, marker=marker, compute=compute,
                          done=done, result=result)), flush=True)


if __name__ == '__main__':
    main()
