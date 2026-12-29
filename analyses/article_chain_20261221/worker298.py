"""Only fixed finite arithmetic in a trial-owned directory. No estimates."""
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from time import perf_counter_ns as now


def launch(depth, lag, code):
    return [sys._base_executable,'-I','-S','-B',str(Path(__file__).resolve()),
            str(depth),str(lag),str(code)]


def calculate(depth, lag, code, root):
    payload = bytearray()
    if root:
        # The controller binds the waiting root before input or delegation.
        Path('first.tmp').write_text(str(os.getpid()),encoding='ascii')
        Path('first.tmp').replace('identity')
        if sys.stdin.buffer.read(1) != b'G':
            return 9
        for _ in range(3):
            block = sys.stdin.buffer.read(1024)
            payload.extend(block)
            if block != bytes(range(256))*4:
                return 9
        if sys.stdin.buffer.read(1) != b'W':
            return 9
    else:
        payload.extend(sys.stdin.buffer.read(3072))
    if len(payload) != 3072 or payload != bytes(range(256))*12:
        return 11
    if depth:
        # The group membership is inherited, not communicated to the estimator.
        proc = sp.Popen(launch(depth-1,lag,code), stdin=sp.PIPE,stdout=sp.DEVNULL,
                        creationflags=sp.CREATE_NO_WINDOW)
        proc.stdin.write(payload)
        proc.stdin.close()
        return 0
    temp = Path('start.tmp')
    temp.write_text(str(os.getpid()),encoding='ascii')
    temp.replace('leaf')
    deadline = now()+10_000_000_000
    while not Path('enrolled').exists():
        if now()>deadline:
            return 10
        time.sleep(0.001)
    begin = now()
    if lag:
        time.sleep(lag/1000)
    compute = now()
    value = sum(k*k for k in range(1,65537)) + sum(payload)
    done = now()
    Path('out').write_text(f'{begin} {compute} {done} {value} {code}',encoding='ascii')
    return code


if __name__=='__main__':
    raise SystemExit(calculate(*(int(arg) for arg in sys.argv[1:4]),len(sys.argv)==5))
