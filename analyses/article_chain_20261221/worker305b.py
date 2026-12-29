"""Fixed arithmetic child. No model or knowledge of the other worker."""
import json
import sys
from time import perf_counter_ns as now, sleep


def main():
    print('ready', flush=True)
    origin = int(sys.stdin.buffer.readline())
    blocks = []
    times = []
    for _ in range(9):
        x = sys.stdin.buffer.read(1024)
        t = now() - origin
        if x != bytes(range(256)) * 4:
            raise ValueError('incomplete block')
        blocks.append(x)
        times.append(t)
        print(t, flush=True)
    delay = origin + 575_000_000 - now()
    if delay > 0:
        sleep(delay / 1e9)
    begin = now() - origin
    value = sum(sum(x) for x in blocks) + sum(k*k for k in range(1, 65537))
    done = now() - origin
    print(json.dumps(dict(arrival=times, compute=begin, done=done, result=value)), flush=True)


if __name__ == '__main__':
    main()
