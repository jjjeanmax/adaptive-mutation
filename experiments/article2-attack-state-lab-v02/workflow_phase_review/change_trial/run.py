"""Local paired transition trial. Programmed purpose, measured work and receiver clocks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from ..delivery_endpoint import measure
from ..evaluate import binding, binding_fields, parse, require, roster_index
from ..external_gate import archived_batches
from ..relation import KINDS
from ..task_replay import INVENTORY, QUEUE, TaskPhaseObserver
from ..task_stream import WORK_CONFIG, WORK_VERSION, decisions, local_clock


LAB = Path(__file__).resolve().parents[2]
MS = 1_000_000
TTL = 300 * MS
PERIOD = 50 * MS
TICKS = 18
CONDITIONS = ('healthy', 'silent_loss', 'delayed')
ASSIGNMENTS = ('routine', 'exercise')
RESOURCES = ('directory', 'directory', 'file')
SOURCES = {'assignment': dict(kinds=sorted(KINDS), max_age_ns=TTL),
           'service': dict(kinds=[QUEUE], max_age_ns=TTL)}
PAYLOAD = b''.join(bytes([unit]) * 64 for unit in range(3))


def encode(obj):
    return (json.dumps(obj, separators=(',', ':'), allow_nan=False) + '\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def wait_until(now, end):
    while (remaining := end - now()) > 0:
        time.sleep(remaining / 1e9)


def events(key, assignment, condition, index, start, token):
    """Emit only current assertions and a source-time census. No phase or interval labels."""
    result = []

    def add(kind, **fields):
        source = 'service' if kind == QUEUE else 'assignment'
        body = dict(key, source_id=source, kind=kind, asof_ns=start, **fields)
        ref = digest(encode([token, kind]))
        result.append(dict(evidence_id=ref, source_id=source, body=body))
        return ref

    if assignment == 'routine' or index == 0:
        add('benign_exclusive_task')
    else:
        add('incident_exclusive_task')
        kind = 'post_compromise_inventory_scope' if index == 1 else 'collection_object_in_goal_registry'
        member = add(kind, operation_id=token)
        add(INVENTORY, member_ids=[member])
    if index == 0 or condition != 'silent_loss':
        add(QUEUE, complete=True, items=[dict(operation_id=token, resource_kind=RESOURCES[index],
                                               admitted_units=3, remaining_units=3)])
    return result


def read_part(root, resource, unit):
    if resource == 'directory':
        return sorted(item.name for item in root.iterdir())[unit].encode()
    with (root / 'part0').open('rb') as stream:
        stream.seek(64 * unit)
        return stream.read(64)


def execute(clock, cfg, pipe, resource_dir, assignment, condition):
    key = binding_fields(binding(cfg, task_bound=True))
    ledger = []
    tokens = [uuid4().hex for _ in RESOURCES]
    now = clock.now_ns
    wait_until(now, cfg['origin_ns'] + PERIOD // 2)
    start = now()
    for i, resource in enumerate(RESOURCES):
        messages = events(key, assignment, condition, i, start, tokens[i])
        delayed = messages.pop() if condition == 'delayed' and i else None
        for message in messages:
            pipe.write(encode(message))
        pipe.flush()
        units = []
        for unit in range(3):
            wait_until(now, start + unit * 100 * MS)
            data = read_part(resource_dir, resource, unit)
            units.append(dict(finished_ns=now(), sha256=digest(data)))
            if delayed and unit == 1:
                wait_until(now, start + 120 * MS)
                pipe.write(encode(delayed))
                pipe.flush()
        wait_until(now, start + TTL)
        end = now()
        ledger.append(dict(operation_id=tokens[i], resource=resource, start_ns=start, end_ns=end, units=units))
        start = end
    return ledger


def start_stream(stack, path, boot, cfg):
    path.mkdir()
    config_path = path / 'config.json'
    raw = encode(cfg)
    config_path.write_bytes(raw)
    common = [str(config_path), '--config-sha256', digest(raw), '--boot', boot]
    prefix = [sys.executable, '-B', '-m']
    stream = prefix + ['workflow_phase_review.task_stream', *common, '--capture-inputs', str(path / 'input')]
    client = prefix + ['workflow_phase_review.task_receiver', *common, str(path / 'output'), '--receiver', 'receiver']
    observer = stack.enter_context(subprocess.Popen(
        stream, cwd=LAB, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    receiver = stack.enter_context(subprocess.Popen(client, cwd=LAB, stdin=observer.stdout, stdout=subprocess.PIPE))
    observer.stdout.close()
    stack.callback(observer.stdin.close)
    return observer, receiver


def finish_stream(path, observer, receiver):
    if observer.wait(timeout=10):
        raise ValueError('observer failed: ' + observer.stderr.read().decode(errors='replace'))
    require(receiver.wait(timeout=10) == 0, 'receiver failed')
    pins = {**parse(observer.stderr.read()), **parse(receiver.stdout.read())}
    files = {f.relative_to(path).as_posix(): f.read_bytes().decode() for f in path.rglob('*') if f.is_file()}
    return dict(pins=pins, files=files)


def lane(path, resource_dir, clock, boot, cfg, assignment, condition):
    with ExitStack() as stack:
        observer, receiver = start_stream(stack, path, boot, cfg)
        with observer.stdin as pipe:
            ledger = execute(clock, cfg, pipe, resource_dir, assignment, condition)
        return dict(assignment=assignment, condition=condition, ledger=ledger,
                    **finish_stream(path, observer, receiver))


def collect(path, *, conditions=CONDITIONS, run_lane=lane):
    path.mkdir(exist_ok=False)
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    clock = local_clock(('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot, boot)
    with TemporaryDirectory() as work, ThreadPoolExecutor(2) as pool, (path / 'raw.jsonl').open('xb') as log:
        root = Path(work)
        pages = root / 'pages'
        pages.mkdir()
        for i in range(3):
            (pages / f'part{i}').write_bytes(PAYLOAD)
        for pair, condition in enumerate(conditions * 3):
            identity = ['local', uuid4().hex, 'one', 'pages', clock.domain]
            origin = clock.now_ns() + 1_000 * MS
            jobs = []
            for assignment in ASSIGNMENTS:
                cfg = dict(binding=identity, task_id=uuid4().hex, profile=WORK_CONFIG,
                           origin_ns=origin, period_ns=PERIOD, tick_count=TICKS, sources=SOURCES)
                jobs.append(pool.submit(run_lane, root / cfg['task_id'], pages, clock, boot, cfg, assignment, condition))
            for job in jobs:
                try:
                    record = job.result()
                except Exception as exc:
                    record = dict(failed=repr(exc))
                log.write(encode(dict(pair=pair, **record)))
                log.flush()


def validate_lane(record, *, sources=SOURCES, make_events=events, start_offset_ns=PERIOD // 2):
    files, pins = record['files'], record['pins']

    def get(name, pin=None):
        data = files[name].encode()
        if pin:
            require(digest(data) == pin, 'changed capture ' + name)
        return data

    cfg = parse(get('config.json'))
    assignment, condition = record['assignment'], record['condition']
    key = binding(cfg, task_bound=True)
    identity = binding_fields(key)
    require(cfg == dict(identity, profile=WORK_CONFIG, origin_ns=cfg['origin_ns'], period_ns=PERIOD,
                        tick_count=TICKS, sources=sources), 'changed registration')
    index = parse(get('input/observations.json', pins['observations_sha256']))
    enrollment, = parse(get('input/roster.json', index['roster_sha256']))
    end = cfg['origin_ns'] + (TICKS + 1) * PERIOD
    require(enrollment == dict(identity, origin_ns=cfg['origin_ns'], period_ns=PERIOD, tick_count=TICKS,
                               end_ns=end)
            and index['sources'] == sources, 'wrong observer inputs')
    roster = roster_index([enrollment], task_bound=True)
    ledger = record['ledger']
    require(len(ledger) == 3, 'missing work history')
    expected = []
    for i, item in enumerate(ledger):
        start = item['start_ns']
        earliest = cfg['origin_ns'] + start_offset_ns
        require((start == ledger[i - 1]['end_ns'] if i else start >= earliest) and
                item['end_ns'] >= start + TTL and item['resource'] == RESOURCES[i] and
                len(item['units']) == 3, 'wrong execution chronology')
        prior = start
        for u, proof in enumerate(item['units']):
            data = f'part{u}'.encode() if i < 2 else PAYLOAD[u*64:(u+1)*64]
            require(max(prior, start + u*100*MS) <= proof['finished_ns'] <= item['end_ns']
                    and proof['sha256'] == digest(data), 'unexpected unit')
            prior = proof['finished_ns']
        expected.extend(make_events(identity, assignment, condition, i, start, item['operation_id']))
    inputs, messages = {}, []
    for ref, entry in index['online_evidence'].items():
        receipt = parse(get('input/' + entry['file'], entry['sha256']))
        body = parse(get('input/' + entry['observation_file'], receipt['observation_sha256']))
        arrived = receipt['available_ns']
        event = dict(body=body, source_id=receipt['source_id'], evidence_id=ref)
        require(len(messages) < len(expected) and event == expected[len(messages)]
                and binding(receipt, task_bound=True) == key and receipt['evidence_id'] == ref
                and entry['source_id'] == receipt['source_id'] and arrived < cfg['origin_ns'] + TICKS*PERIOD
                and (not messages or messages[-1][0] <= arrived), 'unexpected registration')
        delay_target = body['source_id'] == 'owner' if 'owner' in sources else body['kind'] == QUEUE
        if condition == 'delayed' and delay_target and body['asof_ns'] > ledger[0]['start_ns']:
            require(arrived >= body['asof_ns'] + 120*MS, 'delay not applied')
        inputs[ref] = {**receipt, **entry}
        messages.append((arrived, encode(event)))
    raw = get('output/predictions.jsonl', pins['predictions_sha256'])
    rows = [parse(line) for line in raw.splitlines()]
    receipt = parse(get('output/receiver.json', pins['receiver_sha256']))
    require(len(rows) == len(receipt['receipts']) == pins['received'] == TICKS - pins['missing']
            and pins['planned'] == TICKS, 'changed enrollment')
    observer = TaskPhaseObserver(key, sources, measured_work=True)
    remade = {r['tick_ns']: r for r in decisions(observer, sources, archived_batches(roster[key], messages),
                                                 measured=True)}
    for row in rows:
        wanted = remade.pop(row['tick_ns'])
        wanted.update(type='decision', issued_ns=row['issued_ns'], observer_profile=WORK_VERSION)
        require(row == wanted, 'live and replayed decision disagree')
    return enrollment, inputs, rows, receipt, len(expected) - len(messages)


def scenario_reference(record, enrollment):
    """Offline labels follow the frozen work order. Their source is the exercise, not a SOC."""
    phases = ('q0', 'q3', 'q5') if record['assignment'] == 'exercise' else ('q0',) * 3
    key = binding_fields(binding(enrollment, task_bound=True))
    evidence, intervals = {}, []
    for op, phase in zip(record['ledger'], phases, strict=True):
        if op['start_ns'] >= enrollment['end_ns']:
            continue
        scope = dict(key, start_ns=op['start_ns'], end_ns=min(op['end_ns'], enrollment['end_ns']))
        row = dict(scope, phase=phase, context='benign' if phase == 'q0' else 'incident', onset_confirmed=True)
        for purpose, source in [('context', 'scripted_assignment'), ('phase', 'scripted_workflow')]:
            ref = source + '-' + op['operation_id']
            row[purpose + '_evidence_id'] = ref
            doc = dict(scope, source_id=source, authority='laboratory_script',
                       kind=purpose + '_review', value=row[purpose])
            evidence[ref] = dict(doc, sha256=digest(encode(doc)))
        intervals.append(row)
    return evidence, intervals


def score_group(lanes, *, sources=SOURCES):
    enrollment, decisions_log, truth, received = [], [], dict(
        intervals=[], evidence={}, online_source_ids=list(sources), online_evidence={}), []
    policy = dict(profile='Lab02-phase-delivery-policy/2', deadline_ns=40*MS, max_exclusion_risk=[0, 1],
                  layout='paired_envelope', receiver_source_id='receiver', groups=[])
    latencies, units, undelivered = [], [], 0
    clocks = []
    for record, (cfg, events_registered, rows, receipts, pending) in lanes:
        enrollment.append(cfg)
        undelivered += pending
        decisions_log.extend(rows)
        require(receipts['profile'] == 'Lab02-phase-receiver/2' and receipts['source_id'] == 'receiver',
                'wrong receiver')
        received.extend(receipts['receipts'])
        evidence, intervals = scenario_reference(record, cfg)
        require(not truth['online_evidence'].keys() & events_registered.keys()
                and not truth['evidence'].keys() & evidence.keys(), 'identifier reused')
        truth['online_evidence'].update(events_registered)
        truth['evidence'].update(evidence)
        truth['intervals'].extend(intervals)
        policy['groups'].append(dict(binding=cfg['binding'], task_id=cfg['task_id'], group_id=cfg['task_id']))
        for op in record['ledger']:
            units.append(op['end_ns'] - op['start_ns'])
        for event in events_registered.values():
            if event['source_id'] == 'service':
                payload = parse(record['files']['input/' + event['observation_file']])
                clocks.append(event['available_ns'] - payload['asof_ns'])
        latencies.extend(r['received_ns'] - r['tick_ns'] for r in receipts['receipts'])
    receiver = dict(profile='Lab02-phase-receiver/2', source_id='receiver', receipts=received)
    result = measure(enrollment, decisions_log, truth, policy, receiver, task_bound=True)
    return dict(result, registered_late_or_missing_inputs=undelivered, tick_to_receipt_ns=sorted(latencies),
                snapshot_to_registration_ns=sorted(clocks), operation_duration_ns=sorted(units))


def audit(path):
    data = (path / 'raw.jsonl').read_bytes()
    records = [parse(line) for line in data.splitlines()]
    require(len(records) == 18, 'incomplete run')
    checked = []
    used = set()
    for i, record in enumerate(records):
        require('failed' not in record, 'failed task at position ' + str(i))
        require(record['pair'] == i//2 and record['condition'] == CONDITIONS[(i//2) % 3]
                and record['assignment'] == ASSIGNMENTS[i % 2], 'unexpected paired design')
        validated = validate_lane(record)
        cfg = validated[0]
        if i % 2:
            former = checked[-1][1][0]
            require(former['origin_ns'] == cfg['origin_ns'] and former['binding'] == cfg['binding'],
                    'paired enrollment mismatch')
        for token in [cfg['task_id'], *(op['operation_id'] for op in record['ledger'])]:
            require(token not in used, 'reused task or operation identifier')
            used.add(token)
        checked.append((record, validated))
    groups = {}
    for condition in CONDITIONS:
        for assignment in ASSIGNMENTS:
            selected = [item for item in checked if item[0]['condition'] == condition
                        and item[0]['assignment'] == assignment]
            groups[condition + '_' + assignment] = score_group(selected)
    return dict(scope='Scripted laboratory purpose and local reads only. Both label roles share the exercise. '
                      'No external holdout or independent corporate adjudication.',
                raw_sha256=digest(data), groups=groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--collect', type=Path)
    mode.add_argument('--verify', type=Path)
    options = parser.parse_args()
    folder = (options.collect or options.verify).resolve()
    if options.collect:
        collect(folder)
    report = audit(folder)
    result_path = folder / 'results.json'
    if options.collect:
        with result_path.open('xb') as out:
            out.write((json.dumps(report, indent=2, allow_nan=False) + '\n').encode())
    else:
        require(report == parse(result_path.read_bytes()), 'unexpected report')
    print(report['raw_sha256'])
    for name, result in report['groups'].items():
        total = result['all']
        print(name, total['known_phase_ticks'], total['timely_pairs'], total['unknown_phase_ticks'])


if __name__ == '__main__':
    main()
