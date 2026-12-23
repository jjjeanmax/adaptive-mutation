"""One local read, one wait, an independent relative ordering record, then exit."""
import sys
import time


def emit():
    print(time.perf_counter_ns(), flush=True)


if __name__ == '__main__':
    if sys.stdin.buffer.readline() != b'unit\n':
        raise ValueError('missing unit')
    emit()
    if sys.stdin.buffer.readline() != b'release\n':
        raise ValueError('missing release')
    emit()
