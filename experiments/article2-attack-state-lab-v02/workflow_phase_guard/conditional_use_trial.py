"""Paired, local file-lifetime test using one unmodified live /2 decision per enrollment."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from workflow_phase_review.evaluate import PHASES, natural, require
from workflow_phase_review.relation import CODES, UNKNOWN
from workflow_phase_review.task_stream import WORK_CONFIG, WORK_VERSION, local_clock
from .conditional_use import ConditionalUse


ROOT = Path(__file__).resolve().parents[1]
CONTENTS = b'ordinary local document for the registered read\n'
PERIOD = 250_000_000
SOURCE = 'task-authorizations'
KIND = 'benign_exclusive_task'
REASON = 'independently_authorized_exclusive_task'
CONDITIONS = ('active', 'close_after_check', 'receive_after_close', 'no_authorization')
ARMS = ('cached', 'conditional')


def schedule():
    rng = Random(42137)
    items = []
    for _ in range(6):
        block = list(CONDITIONS)
        rng.shuffle(block)
        items.extend(block)
    return items


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False).encode() + b'\n'


def digest(blob):
    return sha256(blob).hexdigest()


def config_for(key, task):
    return dict(profile=WORK_CONFIG, binding=key, task_id=task, tick_count=1, period_ns=PERIOD,
                sources={SOURCE: dict(kinds=[KIND], max_age_ns=PERIOD*8)})


def eligible(row, key, task, tick, now):
    return (row.get('type') == 'decision' and row.get('observer_profile') == WORK_VERSION and
            row.get('binding') == key and row.get('task_id') == task and row.get('tick_ns') == tick and
            row.get('task_applicability') == 'unverified' and not row.get('input_error') and
            row.get('reason') == REASON and row.get('phases') == ['q0'] and
            tick <= row['issued_ns'] <= now < tick + PERIOD)


def collect_one(work, task, condition, key, boot, now, pred, ref):
    config = config_for(key, task)
    cfg = work / 'stream.json'
    config_bytes = encode(config)
    cfg.write_bytes(config_bytes)
    cmd = [sys.executable, '-B', '-m', 'workflow_phase_review.task_stream', str(cfg),
           '--config-sha256', digest(config_bytes), '--boot', boot]
    ref['open_lo'] = now()
    handle = (work / 'document.txt').open('rb')
    ref['open_hi'] = now()
    owner = None

    def close_file():
        ref['content_sha256'] = digest(handle.read())
        ref['close_lo'] = now()
        handle.close()
        ref['close_hi'] = now()

    def finish():
        if owner is None:
            close_file()
        else:
            pred['service_finish'] = owner.finish(close=close_file)

    try:
        with subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0) as child:
            try:
                # Unbuffered stdout: reading ready cannot prefetch the decision.
                wire_ready = child.stdout.readline()
                ready = json.loads(wire_ready)
                pred['ready'] = ready
                owner = ConditionalUse(key, task, origin_ns=ready['origin_ns'], period_ns=PERIOD, tick_count=1,
                                       now_ns=now, eligible_phases=('q0',))
                packet = None
                if condition != 'no_authorization':
                    packet = {'evidence_id': 'auth-' + task, 'source_id': SOURCE, 'body': dict(
                        binding=key, task_id=task, source_id=SOURCE, kind=KIND, asof_ns=now())}
                    data = memoryview(encode(packet))
                    while data:
                        written = child.stdin.write(data)
                        if not written:
                            raise OSError('incomplete local registration write')
                        data = data[written:]
                pred['input'] = packet
                child.stdin.close()
                # Only one decision follows ready. Process exit proves it was issued into the pipe.
                if child.wait(timeout=15):
                    raise ValueError('stream failed: ' + child.stderr.read().decode(errors='replace')[:400])
                if condition == 'receive_after_close':
                    finish()
                pred['receive_lo'] = now()
                wire = child.stdout.readline()
                pred['receive_hi'] = now()
                row = json.loads(wire)
                require(not child.stdout.read(), 'unexpected additional observation tick')
                pred['decision'] = row
                tick = ready['origin_ns'] + PERIOD
                pred['check_lo'] = now()
                cached = not handle.closed and eligible(row, key, task, tick, pred['check_lo'])
                pred['check_hi'] = now()
                pred['cached_check'] = cached
                if condition == 'close_after_check':
                    finish()
                pred['cached_lo'] = now()
                markers = []
                if cached and pred['cached_lo'] < tick + PERIOD:
                    markers.append({'task_id': task, 'tick_ns': tick, 'phase': 'q0'})
                pred['cached_hi'] = now()
                pred['cached_markers'] = markers
                pred['conditional_lo'] = now()
                pred['receipt'] = owner.apply(row)
                pred['conditional_hi'] = now()
                pred['conditional_markers'] = list(owner.markers)
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        if not handle.closed:
            finish()


def collect(folder):
    bootfile = Path('/proc/sys/kernel/random/boot_id')
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot
    clock = local_clock(domain, boot)
    folder.mkdir(exist_ok=False)
    with TemporaryDirectory() as temp, (folder/'decisions.jsonl').open('xb') as decisions, \
            (folder/'file_intervals.jsonl').open('xb') as reference:
        work = Path(temp)
        (work/'document.txt').write_bytes(CONTENTS)
        for index, condition in enumerate(schedule()):
            task = uuid4().hex
            key = ['file-service', uuid4().hex, uuid4().hex, 'ordinary-document', domain]
            enrollment = dict(index=index, condition=condition, binding=key, task_id=task)
            pred, ref = enrollment.copy(), enrollment.copy()
            try:
                collect_one(work, task, condition, key, boot, clock.now_ns, pred, ref)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                pred['collection_error'] = str(error)
            decisions.write(encode(pred))
            decisions.flush()
            reference.write(encode(ref))
            reference.flush()


def state_at(ref, lo, hi):
    # Conservative also at equality: clock quantization can hide event order.
    if ref['open_hi'] < lo <= hi < ref['close_lo']:
        return 'active'
    if ref['close_hi'] < lo <= hi:
        return 'finished'
    return 'boundary'


def audit(pred, ref):
    row, ready = pred['decision'], pred['ready']
    key, task = ref['binding'], ref['task_id']
    condition = ref['condition']
    receipt = pred['receipt']
    use = receipt['use_ns']
    finish = pred['service_finish']
    times = [pred[name] for name in ('receive_lo','receive_hi','check_lo','check_hi','cached_lo','cached_hi',
                                       'conditional_lo','conditional_hi')]
    require(all(natural(t) for t in (*times, ref['open_lo'], ref['open_hi'], ref['close_lo'], ref['close_hi'],
                                     ready['origin_ns'], row['tick_ns'], row['issued_ns'], finish, use,
                                     receipt['tick_ns'])), 'invalid clock sample')
    require(ready['type'] == 'ready' and ready['observer_profile'] == WORK_VERSION and
            ready['binding'] == key and ready['task_id'] == task and ready['tick_count'] == 1 and
            ready['period_ns'] == PERIOD and ready['config_sha256'] == digest(encode(config_for(key, task))),
            'foreign or altered stream registration')
    tick = ready['origin_ns'] + PERIOD
    require(row['binding'] == key and row['task_id'] == task and row['tick_ns'] == tick and
            row['type'] == 'decision' and row['observer_profile'] == WORK_VERSION and
            row['task_applicability'] == 'unverified' and not row.get('input_error'),
            'unexpected decision identity or profile')
    packet = pred['input']
    if condition == 'no_authorization':
        require(packet is None, 'unexpected authorization')
    else:
        stamp = packet['body']['asof_ns']
        expected = dict(evidence_id='auth-' + task, source_id=SOURCE, body=dict(
            source_id=SOURCE, binding=key, task_id=task, kind=KIND, asof_ns=stamp))
        require(packet == expected and natural(stamp) and ready['origin_ns'] <= stamp <= min(finish, times[0]),
                'authorization identity or time')
    authorized = packet is not None and row['evidence_ids'] == [packet['evidence_id']]
    if authorized:
        require(row['phases'] == ['q0'] and row['reason'] == REASON and packet['body']['asof_ns'] < tick,
                'unsupported point')
    else:
        require(row['phases'] == list(PHASES) and row['evidence_ids'] == [] and
                row['reason'] == 'no_exclusive_task_context', 'unsupported ambiguity')
    # This registration has only the authorization source, no queue or work sensor.
    require(row['context_only_phases'] == row['phases'] and row['context_only_evidence_ids'] == row['evidence_ids']
            and row['work_evidence_used'] is False and row['work_evidence_ids'] == [] and row['snapshot_ns'] is None
            and row['queue_status'] == 'not_received' and row['telemetry'] == 'unknown'
            and row['work_at_snapshot'] == dict.fromkeys(CODES, UNKNOWN), 'inconsistent source evidence')
    require(ref['content_sha256'] == digest(CONTENTS) and
            ref['open_lo'] <= ref['open_hi'] <= ready['origin_ns'] <= finish <= ref['close_lo'] <= ref['close_hi'],
            'invalid independent file lifetime')
    # The collector waits for the child's exit before it starts reading the decision.
    require(times == sorted(times) and tick <= row['issued_ns'] <= pred['receive_lo'], 'inconsistent clocks')
    # The owner synchronously reserves and closes in one of three gaps. Reconstruct
    # possible orders from the clocks, leaving ties and the planned-order score separate.
    before_read = row['issued_ns'] <= finish and ref['close_hi'] <= pred['receive_lo']
    after_check = pred['check_hi'] <= finish and ref['close_hi'] <= pred['cached_lo']
    after_use = pred['conditional_hi'] <= finish
    require(before_read or after_check or after_use, 'inconsistent service closure')
    checked = state_at(ref, pred['check_lo'], pred['check_hi'])
    eligible_at_check = eligible(row, key, task, tick, pred['check_lo'])
    before_read = before_read and pred['cached_check'] is False
    after_check = after_check and pred['cached_check'] is eligible_at_check
    after_use = after_use and pred['cached_check'] is eligible_at_check
    require(before_read or after_check or after_use, 'cached check mismatch')
    cached = pred['cached_check'] and pred['cached_lo'] < tick + PERIOD
    require(pred['cached_markers'] == ([dict(task_id=task, tick_ns=tick, phase='q0')] if cached else []),
            'cached marker mismatch')
    atomic = receipt['applied']
    require(pred['conditional_lo'] <= use <= pred['conditional_hi'] and receipt['tick_ns'] == tick and
            type(atomic) is bool and pred['conditional_markers'] == ([receipt] if atomic else []),
            'conditional receipt or marker mismatch')
    possible = {'task_finished'} if before_read or after_check else set()
    if after_use:
        # Admission itself was not logged. Creating the packet bounds it from above.
        admission_upper = packet['body']['asof_ns'] if packet else pred['receive_lo']
        if admission_upper > tick:
            possible.add('invalid_issue_time')
        if use >= tick + PERIOD:
            possible.add('expired')
        else:
            possible.add('applied' if eligible(row, key, task, tick, use) else 'ineligible_estimate')
    require(receipt['status'] in possible and atomic == (receipt['status'] == 'applied') and
            receipt['phase'] == ('q0' if atomic else None), 'invalid use receipt')
    states = {arm: state_at(ref, pred[arm+'_lo'], pred[arm+'_hi']) for arm in ARMS}
    if condition in ('active','no_authorization'):
        order_ok = all(value == 'active' for value in states.values())
    elif condition == 'close_after_check':
        order_ok = checked == 'active' and all(value == 'finished' for value in states.values())
    else:
        order_ok = row['issued_ns'] < ref['close_lo'] and ref['close_hi'] < pred['receive_lo']
    return dict(states=states, applied=dict(cached=cached, conditional=atomic),
                order_ok=order_ok, singleton=authorized, issued_late=row['issued_ns'] >= tick+PERIOD,
                use_deadline={arm: ('before' if pred[arm+'_hi'] < tick+PERIOD else
                                    'expired' if pred[arm+'_lo'] >= tick+PERIOD else 'boundary') for arm in ARMS},
                receipt_status=receipt['status'])


def report(folder):
    files = [folder / name for name in ('decisions.jsonl', 'file_intervals.jsonl')]
    decisions, refs = [[json.loads(line) for line in file.read_bytes().splitlines()] for file in files]
    conditions = schedule()
    require(len(decisions) == len(refs) <= len(conditions), 'unpaired records')
    seen = set()
    totals = {arm: Counter({f'{s}_{a}':0 for s in ('active','finished','boundary')
                           for a in ('applied','withheld')}) for arm in ARMS}
    deadlines = {arm: Counter() for arm in ARMS}
    strata = {c: Counter() for c in CONDITIONS}
    statuses = Counter()
    for i, (pred, ref) in enumerate(zip(decisions, refs)):
        require(all(pred[k] == ref[k] for k in ('index','condition','task_id','binding')) and
                i == ref['index'] and ref['condition'] == conditions[i] and ref['task_id'] not in seen,
                'enrollment or schedule mismatch')
        seen.add(ref['task_id'])
        group = strata[conditions[i]]
        if 'collection_error' in pred:
            group['missing'] += 1
            continue
        outcome = audit(pred, ref)
        group['paired'] += 1
        group['order_confirmed'] += int(outcome['order_ok'])
        group['singleton'] += int(outcome['singleton'])
        group['issued_after_deadline'] += int(outcome['issued_late'])
        statuses[outcome['receipt_status']] += 1
        for arm in ARMS:
            label = outcome['states'][arm] + ('_applied' if outcome['applied'][arm] else '_withheld')
            totals[arm][label] += 1
            group[arm+'_'+label] += 1
            deadlines[arm][outcome['use_deadline'][arm]] += 1
    for condition in conditions[len(decisions):]:
        strata[condition]['missing'] += 1
    paired = sum(sum(c.values()) for c in totals.values()) // len(ARMS)
    return dict(planned=len(conditions), paired=paired, missing=len(conditions)-paired, paired_outcomes=totals,
                use_relative_to_deadline=deadlines, conditional_status=statuses, by_condition=strata,
                raw_sha256={file.name:digest(file.read_bytes()) for file in files})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    if not args.verify:
        collect(args.folder)
    result = report(args.folder)
    result_path = args.folder / 'result.json'
    if args.verify:
        require(result == json.loads(result_path.read_bytes()), 'published result or raw digest differs')
    else:
        with result_path.open('xb') as file:
            file.write(encode(result))
    print(json.dumps(result, indent=2, sort_keys=True))
