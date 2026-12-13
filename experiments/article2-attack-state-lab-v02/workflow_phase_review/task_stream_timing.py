"""Measure local task-stream issuance and stdout arrival with an open, silent input pipe."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import threading
from uuid import uuid4

from . import task_stream
from .evaluate import require


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False) + '\n').encode()


def measure(output, mode='monotonic', ticks=100, period_ms=10):
    require(mode in ('monotonic', 'qpc'), 'unknown clock mode')
    require(ticks > 0 and period_ms > 0, 'expected positive ticks and period')
    boot_file = Path('/proc/sys/kernel/random/boot_id')
    boot = boot_file.read_text().strip() if boot_file.is_file() else 'local-run-' + uuid4().hex
    domain = ('QPC/' if mode == 'qpc' else 'CLOCK_MONOTONIC/') + boot
    clock = task_stream.local_clock(domain, boot)
    owner = {'binding': ['local-observer', 'silent-stream', 'one-instance', 'passive-scope', domain],
             'task_id': 'timing-run'}
    period = period_ms * 1_000_000
    config = {**owner, 'profile': task_stream.CONFIG, 'period_ns': period, 'tick_count': ticks,
              'sources': {'unused': {'kinds': ['task_completion_recorded'], 'max_age_ns': period}}}
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    config_path = output / 'config.json'
    config_raw = json_bytes(config)
    config_path.write_bytes(config_raw)
    pin = sha256(config_raw).hexdigest()
    cmd = [sys.executable, '-B', '-m', 'workflow_phase_review.task_stream', str(config_path),
           '--config-sha256', pin, '--boot', boot]
    started = datetime.now(timezone.utc).isoformat()
    lines, received = [], []
    with (output / 'stderr.log').open('wb') as errors, subprocess.Popen(
            cmd, cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=errors) as child:
        timeout = threading.Timer(ticks * period / 1e9 + 15, child.kill)
        timeout.start()
        try:
            while True:
                line = child.stdout.readline()
                timestamp = clock.now_ns()
                if not line:
                    break
                lines.append(line)
                received.append(timestamp)
            code = child.wait()
        finally:
            timeout.cancel()
            timeout.join()
    raw_files = {'stdout.jsonl': b''.join(lines),
                 'receive_ns.jsonl': b''.join(json_bytes(v) for v in received)}
    for name, raw in raw_files.items():
        (output / name).write_bytes(raw)
    require(code == 0 and len(lines) == ticks + 1, 'stream failed or incomplete; see raw files')
    ready, *rows = [json.loads(line) for line in lines]
    require(ready['type'] == 'ready' and ready['config_sha256'] == pin and ready['tick_count'] == ticks
            and ready['period_ns'] == period and ready['clock_function'] == clock.function
            and ready['clock_implementation'] == clock.implementation
            and ready['clock_resolution_ns'] == clock.resolution_ns
            and ready['period_below_clock_resolution'] == (period < clock.resolution_ns),
            'ready grid, hash or clock disagrees with receiver')
    require(all(r['observer_profile'] == task_stream.VERSION and
                r['binding'] == owner['binding'] and r['task_id'] == owner['task_id']
                for r in [ready, *rows]), 'foreign task or clock domain')
    issued_lag, arrival_lag = [], []
    for i, (row, arrival) in enumerate(zip(rows, received[1:], strict=True), 1):
        tick = ready['origin_ns'] + i * period
        require(row['type'] == 'decision' and row['tick_ns'] == tick and tick <= row['issued_ns'] <= arrival,
                'missing tick or incompatible timestamps')
        require(row['task_applicability'] == 'unverified' and not row['evidence_ids']
                and 'input_error' not in row and row['phases'] == list(task_stream.PHASES),
                'unexpected state on silent input')
        issued_lag.append(row['issued_ns'] - tick)
        arrival_lag.append(arrival - tick)

    def describe(samples):
        return {'min': min(samples), 'median': median(samples), 'max': max(samples)}

    result = {
        'scope': 'one local open silent pipe, consumer timestamp immediately after stdout.readline',
        'started_utc': started, 'os': platform.platform(), 'python': sys.version, 'clock_domain': domain,
        'clock_function': clock.function, 'clock_implementation': clock.implementation,
        'clock_resolution_ns': clock.resolution_ns,
        'period_below_clock_resolution': ready['period_below_clock_resolution'],
        'period_ns': period, 'scheduled': ticks, 'received_and_bound': len(rows),
        'received_strictly_before_next_tick': sum(d < period for d in arrival_lag),
        'issue_minus_tick_ns': describe(issued_lag), 'receive_minus_tick_ns': describe(arrival_lag),
        'file_sha256': {'config.json': pin, **{n: sha256(v).hexdigest() for n, v in raw_files.items()}},
        'source_sha256': {name: sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in
                          ('task_stream.py', 'task_replay.py', 'task_stream_timing.py')},
    }
    (output / 'summary.json').write_bytes(json_bytes(result))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='fresh directory for raw files and summary')
    parser.add_argument('--clock', choices=('monotonic', 'qpc'), default='monotonic')
    parser.add_argument('--ticks', type=int, default=100)
    parser.add_argument('--period-ms', type=int, default=10)
    args = parser.parse_args()
    print(json.dumps(measure(args.output, args.clock, args.ticks, args.period_ms), indent=2))
