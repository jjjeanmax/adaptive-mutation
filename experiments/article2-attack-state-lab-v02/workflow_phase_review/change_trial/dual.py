"""Two physical observers of each local task, with and without a separate runtime census."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import partial
import json
from pathlib import Path
from threading import Lock
from uuid import uuid4

from . import run
from ..evaluate import binding, binding_fields, parse, require
from ..task_replay import NATIVE


CONDITIONS = ('healthy', 'queue_loss', 'both_lost', 'wrong_type')
METHODS = ('queue', 'dual')
SOURCES = dict(queue=run.SOURCES, dual=dict(run.SOURCES, runtime=dict(
    kinds=[NATIVE], max_age_ns=run.TTL, operation_code_map={'listDir': 'A', 'readFile': 'B'},
    corroborates_queue='service')))
TYPES = {'directory': 'listDir', 'file': 'readFile'}


class Registry:
    """Published by one task executor. The reader receives only this object and a clock."""

    def __init__(self):
        self.lock = Lock()
        self.current = None

    def change(self, now, item):
        with self.lock:
            self.current = item
            return now()

    def sample(self, now):
        with self.lock:
            token, kind = self.current
            return dict(observed_ns=now(), operation_id=token, operation_type=kind)


def primary_messages(key, assignment, condition, index, start, token):
    channel = 'silent_loss' if condition in ('queue_loss', 'both_lost') else 'healthy'
    return run.events(key, assignment, channel, index, start, token)


def runtime_messages(key, sample, condition, index):
    # Transport fault injection happens after saving the actual unmodified register reading.
    if index and condition == 'both_lost':
        return []
    kind = sample['operation_type']
    if index and condition == 'wrong_type':
        kind = 'readFile' if kind == 'listDir' else 'listDir'
    token = sample['operation_id']
    body = dict(key, source_id='runtime', kind=NATIVE, asof_ns=sample['observed_ns'], complete=True,
                items=[dict(operation_id=token, operation_type=kind)])
    return [dict(evidence_id=run.digest(run.encode([token, NATIVE])), source_id='runtime', body=body)]


def send(pipe, messages):
    if messages:
        pipe.write(b''.join(run.encode(item) for item in messages))
        pipe.flush()


def execute(now, cfg, pipes, pages, assignment, condition):
    key = binding_fields(binding(cfg, task_bound=True))
    ledger = []
    register = Registry()
    operations = [(uuid4().hex, TYPES[resource]) for resource in run.RESOURCES]
    with ThreadPoolExecutor(1) as reader:
        run.wait_until(now, cfg['origin_ns'] + run.PERIOD // 2)
        start = register.change(now, operations[0])
        for i, resource in enumerate(run.RESOURCES):
            token = operations[i][0]
            common = primary_messages(key, assignment, condition, i, start, token)
            # Alternate the first writer to avoid always giving one pipe a head start.
            order = METHODS if (cfg['origin_ns'] // run.MS + i) % 2 else METHODS[::-1]
            for method in order:
                send(pipes[method], common)
            units = []
            for unit in range(3):
                run.wait_until(now, start + unit * 100 * run.MS)
                data = run.read_part(pages, resource, unit)
                units.append(dict(finished_ns=now(), sha256=run.digest(data)))
                if unit == 0:
                    sample = reader.submit(register.sample, now).result(timeout=2)
                    send(pipes['dual'], runtime_messages(key, sample, condition, i))
            run.wait_until(now, start + run.TTL)
            end = register.change(now, operations[i + 1] if i + 1 < len(operations) else None)
            ledger.append(dict(operation_id=token, resource=resource, start_ns=start, end_ns=end,
                               units=units, registry=sample))
            start = end
    return ledger


def lane(path, pages, clock, boot, cfg, assignment, condition):
    path.mkdir()
    with ExitStack() as stack:
        processes = {m: run.start_stream(stack, path / m, boot, dict(cfg, sources=SOURCES[m])) for m in METHODS}
        pipes = {m: pair[0].stdin for m, pair in processes.items()}
        ledger = execute(clock.now_ns, cfg, pipes, pages, assignment, condition)
        for pipe in pipes.values():
            pipe.close()
        captures = {m: run.finish_stream(path / m, *pair) for m, pair in processes.items()}
    return dict(assignment=assignment, condition=condition, ledger=ledger, captures=captures)


def recorded_events(ledger, key, assignment, condition, index, start, token):
    op = ledger[index]
    sample = op['registry']
    require(sample['operation_id'] == token and sample['operation_type'] == TYPES[op['resource']]
            and op['units'][0]['finished_ns'] <= sample['observed_ns'] <= op['units'][1]['finished_ns']
            and start <= sample['observed_ns'] < op['end_ns'], 'invalid actual runtime sample')
    return (primary_messages(key, assignment, condition, index, start, token)
            + runtime_messages(key, sample, condition, index))


def validate(record):
    require(set(record['captures']) == set(METHODS), 'missing method')
    pair = {}
    for method in METHODS:
        lane_record = dict(assignment=record['assignment'], condition=record['condition'],
                           ledger=record['ledger'], **record['captures'][method])
        make = primary_messages if method == 'queue' else partial(recorded_events, record['ledger'])
        checked = run.validate_lane(lane_record, sources=SOURCES[method], make_events=make)
        for receipt in checked[1].values():
            body = parse(lane_record['files']['input/' + receipt['observation_file']])
            require(body['asof_ns'] <= receipt['available_ns'], 'registration predates sampling')
        pair[method] = lane_record, checked
    require(pair['queue'][1][0] == pair['dual'][1][0], 'methods did not observe the same registration')
    return pair


def paired_changes(items):
    """Match by task and change. Do not infer joint success from marginal totals."""
    counts = Counter()
    for pair in items:
        reports = {m: run.score_group([pair[m]], sources=SOURCES[m])['task_changes']['per_change']
                   for m in METHODS}
        require(reports['queue'].keys() == reports['dual'].keys(), 'unpaired reference transitions')
        for change in reports['queue']:
            observations = [reports[m][change] for m in METHODS]
            require(all(item['changes'] == 1 for item in observations), 'ambiguous repeated change')
            old, new = (item['combined']['both_current'] for item in observations)
            counts[{(0, 0): 'neither', (1, 0): 'queue_only', (0, 1): 'dual_only', (1, 1): 'both'}[old, new]] += 1
    return {k: counts[k] for k in ('neither', 'queue_only', 'dual_only', 'both')}


def audit(path):
    raw = (path / 'raw.jsonl').read_bytes()
    records = [parse(line) for line in raw.splitlines()]
    require(len(records) == len(CONDITIONS)*6, 'incomplete paired series')
    checked = []
    used = set()
    for i, record in enumerate(records):
        require('failed' not in record, 'failed task at position ' + str(i))
        require(record['pair'] == i//2 and record['condition'] == CONDITIONS[(i//2) % len(CONDITIONS)]
                and record['assignment'] == run.ASSIGNMENTS[i % 2], 'unexpected design')
        pair = validate(record)
        cfg = pair['queue'][1][0]
        if i % 2:
            former = checked[-1]['queue'][1][0]
            require(former['origin_ns'] == cfg['origin_ns'] and former['binding'] == cfg['binding'],
                    'paired enrollment mismatch')
        for token in [cfg['task_id'], *(op['operation_id'] for op in record['ledger'])]:
            require(token not in used, 'reused task or operation identifier')
            used.add(token)
        checked.append(pair)
    groups = {}
    for condition in CONDITIONS:
        for assignment in run.ASSIGNMENTS:
            items = [pair for pair, row in zip(checked, records, strict=True)
                     if row['condition'] == condition and row['assignment'] == assignment]
            current = {m: run.score_group([pair[m] for pair in items], sources=SOURCES[m]) for m in METHODS}
            current['paired_changes'] = paired_changes(items)
            current['sample_after_start_ns'] = sorted(op['registry']['observed_ns'] - op['start_ns']
                                                     for pair in items for op in pair['dual'][0]['ledger'])
            current['sample_to_registration_ns'] = sorted(
                event['available_ns'] - parse(lane_record['files']['input/' + event['observation_file']])['asof_ns']
                for pair in items for lane_record, checked_lane in [pair['dual']]
                for event in checked_lane[1].values() if event['source_id'] == 'runtime')
            groups[condition + '_' + assignment] = current
    return dict(scope='Same local service and scripted purpose. Separate runtime measurement and receiver pipes. '
                      'No externally adjudicated incidents or measured protective effects.',
                raw_sha256=run.digest(raw), groups=groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--collect', type=Path)
    mode.add_argument('--verify', type=Path)
    args = parser.parse_args()
    folder = (args.collect or args.verify).resolve()
    if args.collect:
        run.collect(folder, conditions=CONDITIONS, run_lane=lane)
    report = audit(folder)
    result = folder / 'results.json'
    if args.collect:
        with result.open('xb') as output:
            output.write((json.dumps(report, indent=2, allow_nan=False) + '\n').encode())
    else:
        require(report == parse(result.read_bytes()), 'unexpected report')
    print(report['raw_sha256'])
    for name, summary in report['groups'].items():
        print(name, summary['paired_changes'], *(summary[m]['task_changes']['all']['combined']['current_correct']
                                                for m in METHODS))


if __name__ == '__main__':
    main()
