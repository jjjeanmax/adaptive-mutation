"""Receive one passive task stream at the observer's actual output boundary.

The receiver has no access to the label journal. Each process owns one
registered task on one local boot. Only a paired decision envelope is valid.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .evaluate import PHASES, binding, binding_fields, names, natural, parse, require
from .task_replay import distinct_sources
from .task_stream import WORK_CONFIG, WORK_VERSION, load_config


def decision_digest(row):
    """Bind the entire decoded decision, including scope, evidence, issue and expiry."""
    data = json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=True)
    return sha256(data.encode('ascii')).hexdigest()


def receive(pipe, clock, config, config_pin, receiver, folder, *, on_delivery=None):
    require(config['profile'] == WORK_CONFIG and 'origin_ns' in config, 'expected a pre-enrolled /2 stream')
    require(isinstance(receiver, str) and distinct_sources((*config['sources'], receiver)),
            'expected a separate receiver')
    key = binding(config, task_bound=True)
    require(clock.domain == key[4], 'receiver clock differs from registered task')
    origin, period, count = (config[k] for k in ('origin_ns', 'period_ns', 'tick_count'))
    ready = parse(pipe.readline())
    require(ready['type'] == 'ready' and ready['observer_profile'] == WORK_VERSION and
            ready['config_sha256'] == config_pin and binding(ready, task_bound=True) == key and
            all(natural(ready[k]) and ready[k] == config[k] for k in ('origin_ns', 'period_ns', 'tick_count'))
            and ready['clock_function'] == clock.function and ready['clock_implementation'] == clock.implementation
            and natural(ready['started_ns']), 'stream did not acknowledge the registered grid and clock')
    receipts = []
    previous_tick, previous_issue, last_read = origin, ready['started_ns'], ready['started_ns']
    raw_rows = []
    while True:
        line = pipe.readline()
        if not line:
            break
        # Completion of the full line, before decoding, disk I/O or scoring.
        arrived = clock.now_ns()
        row = parse(line)
        require(row['type'] == 'decision' and row['observer_profile'] == WORK_VERSION
                and binding(row, task_bound=True) == key, 'unexpected decision identity')
        tick, issued = row['tick_ns'], row['issued_ns']
        require(natural(tick) and previous_tick < tick <= origin + period * count and (tick-origin) % period == 0,
                'duplicate, reversed or off-grid delivery')
        require(natural(issued) and natural(arrived) and max(tick, previous_issue) <= issued <= arrived
                and last_read <= arrived, 'invalid local delivery chronology')
        arms = dict(context=row['context_only_phases'], combined=row['phases'])
        require(all(names(p) and p for p in arms.values()) and
                set(arms['combined']) <= set(arms['context']) <= set(PHASES), 'invalid delivered phase sets')
        receipts.append(dict(**binding_fields(key), tick_ns=tick, received_ns=arrived,
                             receiver_clock_domain=clock.domain, observed_phase_sets=arms,
                             decision_sha256=decision_digest(row)))
        if on_delivery is not None:
            # Never share mutable records with the consumer or accept its own receipt time.
            on_delivery(parse(line), parse(json.dumps(receipts[-1])))
        raw_rows.append(line if line.endswith(b'\n') else line + b'\n')
        previous_tick, previous_issue, last_read = tick, issued, arrived
    document = dict(profile='Lab02-phase-receiver/2', source_id=receiver, receipts=receipts)
    result = dict(planned=count, received=len(receipts), missing=count-len(receipts))
    for name, content, field in (
        ('predictions.jsonl', b''.join(raw_rows), 'predictions_sha256'),
        ('receiver.json', (json.dumps(document, allow_nan=False)+'\n').encode(), 'receiver_sha256'),
    ):
        with (folder / name).open('xb') as f:
            f.write(content)
        result[field] = sha256(content).hexdigest()
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--config-sha256', required=True)
    parser.add_argument('--receiver', required=True)
    parser.add_argument('--boot')
    args = parser.parse_args()
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else args.boot
    require(args.boot is None or boot == args.boot, 'foreign boot')
    config, clock = load_config(args.config, args.config_sha256, boot)
    args.destination.mkdir(mode=0o700, exist_ok=False)
    print(json.dumps(receive(sys.stdin.buffer, clock, config, args.config_sha256, args.receiver, args.destination)))
