"""Acquire one blinded decision stream and two independent local transaction journals."""
from argparse import ArgumentParser
from contextlib import ExitStack
import gzip
from hashlib import sha256
from itertools import product
import json
import multiprocessing
import os
from pathlib import Path
import random
import tempfile
import time
import uuid

from workflow_phase_benign_control.collect import attestation, nap_until
from workflow_phase_controlled.collect import poll_event, read_part, receive, setup_shop
from workflow_phase_controlled.design import EXPECTED, canonical
from .observer import Observer


HERE = Path(__file__).resolve().parent
LAB = HERE.parent
PLAN = json.loads((HERE / 'protocol.json').read_bytes())
ARMS = PLAN['arms']
MS = 1_000_000
CLOCK = time.perf_counter_ns


def schedule():
    cases = list(product(('routine', 'rehearsal'), ('general', 'restricted'), ('AB', 'BA')))
    rows = cases * PLAN['repetitions']
    random.Random(PLAN['seed']).shuffle(rows)
    return rows


PRIVATE_DEST = {'routine': 'maintenance-receipts', 'rehearsal': 'exercise-worksheet'}
PERMITTED = {'restricted': ('shelf', 'sample'), 'general': ('shelf', 'sample', 'index', 'indicator', 'mailbox')}


def coordinator(command, channel, folder):
    command.send(attestation('coordinator'))
    sid, parent, purpose, order, origin = command.recv()
    nap_until(origin + PLAN['start_offset_ms'] * MS)
    resources = {'A': 'shelf', 'B': 'sample'}
    records = []
    books = {}
    for slot, code in enumerate('A' + order + 'B'):
        child = uuid.uuid4().hex
        private_purpose = purpose if slot in (1, 2) else 'routine'
        switched = CLOCK()
        channel.send(('book', sid, parent, child))
        if channel.recv() != child:
            raise ValueError('booking mismatch')
        sent = CLOCK()
        channel.send((child, resources[code]))
        acknowledged, parts = channel.recv()
        returned = CLOCK()
        if child != acknowledged or parts != EXPECTED[resources[code]]:
            raise ValueError('return does not match the authorized child operation')
        destination = PRIVATE_DEST[private_purpose]
        receipt = dict(sid=sid, parent_task=parent, child=child, parts=parts)
        path = folder / destination
        with path.open('ab') as out:
            out.write(canonical(receipt) + b'\n')
        books[destination] = path
        records.append(dict(slot=slot, child=child, private_purpose=private_purpose, resource=resources[code],
                            switched_ns=switched, sent_ns=sent, returned_ns=returned, parts=parts,
                            private_destination=destination, receipt_sha256=sha256(canonical(receipt)).hexdigest()))
        nap_until(returned + PLAN['between_calls_ms'] * MS)
    closed = CLOCK()
    command.send(dict(sid=sid, parent_task=parent, private_job=purpose, order=order,
                      stages=records, closed_ns=closed,
                      private_receipts={name: [json.loads(row) for row in path.read_bytes().splitlines()]
                                        for name, path in books.items()}))


def service(command, channel, publications, folder):
    command.send(attestation('worker'))
    sid, parent, epoch, facility, expiry = command.recv()
    reads = []
    for _ in range(PLAN['stages']):
        action, bound_sid, bound_parent, child = channel.recv()
        if (action, bound_sid, bound_parent) != ('book', sid, parent):
            raise ValueError('foreign enrollment')
        envelope = dict(sid=sid, parent_task=parent, child=child)
        publications.send(dict(envelope, kind='enroll', source_ns=CLOCK(), expiry_ns=expiry, facility=facility))
        channel.send(child)
        requested, name = channel.recv()
        if requested != child or name not in PERMITTED[facility]:
            raise ValueError('unexpected request')
        code = 'A' if name == 'shelf' else 'B'
        begin = CLOCK()
        proof = [sid, epoch, code, child, 3, begin, 1]
        parts = []
        for i in range(3):
            deadline = begin + (i + 1) * PLAN['part_ms'] * MS
            while CLOCK() < deadline:
                publications.send(dict(envelope, kind='snapshot', source_ns=CLOCK(), revision=i+1,
                                       items=[[code, child, 3-i, proof]]))
                time.sleep(.003)
            parts.append(read_part(folder, name, i))
        end = CLOCK()
        channel.send((child, parts))
        publications.send(dict(envelope, kind='finish', source_ns=end))
        reads.append(dict(child=child, begin_ns=begin, end_ns=end, parts=parts))
    command.send(reads)


def observe(feed, receiver, metadata, rotation):
    observers = {key: Observer(metadata, key, PLAN['max_age_ms'] * MS) for key in ARMS}
    journal = []
    pending = None
    active = True
    for step in range(1, PLAN['ticks'] + 1):
        tick = metadata['origin_ns'] + step * PLAN['period_ms'] * MS
        while True:
            if pending is not None and pending['available_ns'] < tick:
                for observer in observers.values():
                    observer.ingest(pending)
                pending = None
            if pending is not None or CLOCK() >= tick:
                break
            if not active:
                nap_until(tick)
                continue
            event, active = poll_event(feed, .0005)
            if event is not None:
                pending = dict(event, available_ns=CLOCK())
                journal.append(pending)
        offset = (rotation + step) % len(ARMS)
        for arm in ARMS[offset:] + ARMS[:offset]:
            row = observers[arm].decide(tick)
            receiver.send([arm, tick, CLOCK(), row])
    receiver.send(None)
    if not receiver.poll(8):
        raise ValueError('receiver failed to close')
    delivered = [dict(arm=arm, tick_ns=tick, issued_ns=issued, received_ns=arrived, **row)
                 for arrived, arm, tick, issued, row in receiver.recv()]
    return journal, delivered


def binary_write(path, data):
    with path.open('xb') as f:
        f.write(data)


def episode(idx, case, folder, dest, commit, registration):
    purpose, facility, order = case
    setup_shop(folder)
    os.environ['LAB02_QPC_TRANSFER_DIRECTORY'] = str(folder)
    own = attestation('observer')
    ctx = multiprocessing.get_context('spawn')
    ca, cchild = ctx.Pipe()
    sc, schild = ctx.Pipe()
    rc, rchild = ctx.Pipe()
    lane, peer = ctx.Pipe()
    feed, writer = ctx.Pipe(duplex=False)
    with ExitStack() as clean:
        for endpoint in (ca, cchild, sc, schild, rc, rchild, lane, peer, feed, writer):
            clean.callback(endpoint.close)
        for fn, args in [(coordinator, (cchild, lane, folder)), (service, (schild, peer, writer, folder)),
                         (receive, (rchild,))]:
            proc = ctx.Process(target=fn, args=args)
            proc.start()
            clean.callback(proc.join, 3)
            clean.callback(proc.terminate)
        for child_endpoint in (cchild, schild, rchild, lane, peer, writer):
            child_endpoint.close()
        if not all(p.poll(12) for p in (ca, sc, rc)):
            raise ValueError('missing READY')
        clocks = [own, ca.recv(), sc.recv(), rc.recv()]
        if len({(c['boot_domain_sha256'], c['implementation'], c['nominal_resolution_s']) for c in clocks}) != 1:
            raise ValueError('different clock domains')
        sid, parent, epoch = [uuid.uuid4().hex for _ in range(3)]
        metadata = dict(sid=sid, parent_task=parent, epoch=epoch, scope='bookings/' + parent,
                        clock_domain='QPC/' + own['boot_domain_sha256'], origin_ns=CLOCK() + 55 * MS)
        expiry = metadata['origin_ns'] + (PLAN['ticks'] + 1) * PLAN['period_ms'] * MS
        sc.send((sid, parent, epoch, facility, expiry))
        ca.send((sid, parent, purpose, order, metadata['origin_ns']))
        events, deliveries = observe(feed, rc, metadata, idx)
        frozen = canonical(dict(metadata, events=events, deliveries=deliveries, clock_attestations=clocks,
                                commit=commit, registration_sha256=registration))
        binary_write(dest / f'pred-{idx:02}.json.gz', gzip.compress(frozen, mtime=0))
        fixed = time.time_ns()
        if not all(p.poll(8) for p in (ca, sc)):
            raise ValueError('reference missing')
        reference = dict(ca.recv(), worker_reads=sc.recv(), pred_sha256=sha256(frozen).hexdigest(),
                         fixed_utc_ns=fixed, opened_utc_ns=time.time_ns())
        binary_write(dest / f'ref-{idx:02}.json', canonical(reference))


def registered():
    raw = (HERE / 'registration.json').read_bytes()
    for path, digest in json.loads(raw)['sha256'].items():
        if sha256((LAB / path).read_bytes()).hexdigest() != digest:
            raise ValueError('registered bytes differ: ' + path)
    return sha256(raw).hexdigest()


def main(commit):
    if len(commit) != 40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('published registration commit required')
    digest = registered()
    dest = HERE / 'measured'
    dest.mkdir()
    for i, case in enumerate(schedule()):
        binary_write(dest / f'start-{i:02}.json', canonical(dict(index=i, utc_ns=time.time_ns())))
        try:
            with tempfile.TemporaryDirectory() as work:
                episode(i, case, Path(work), dest, commit, digest)
        except Exception as exc:
            binary_write(dest / f'failed-{i:02}.json', canonical(dict(type=type(exc).__name__, detail=str(exc))))
            raise


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit', required=True)
    main(parser.parse_args().published_commit)
