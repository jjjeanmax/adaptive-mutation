"""Paired, passive task observers over a separately journaled EVE file service."""
from contextlib import ExitStack
from itertools import permutations
from pathlib import Path
from random import Random
import sys
from uuid import uuid4

from . import run
from .eve_transport import Guest
from ..evaluate import require
from ..relation import KINDS, PHASE_REQUIREMENTS, PHASES
from ..task_assignment import EXECUTION, OPERATION, make_registration
from ..task_replay import INVENTORY, QUEUE, TaskPhaseObserver

PLAN = '9e55dca2b1b6e1478d49c55b29cfae953c1f08a6'
CONDITIONS = ('healthy', 'lost', 'delayed', 'neighbor', 'edit', 'common')
TTL = 5_000_000_000
BUDGET = 250_000_000
BASE = {'assignment': dict(kinds=sorted(KINDS), max_age_ns=TTL),
        'owner': dict(kinds=[OPERATION], max_age_ns=TTL),
        'service': dict(kinds=[QUEUE], max_age_ns=TTL)}
SERIAL = dict(BASE, execution=dict(kinds=[EXECUTION], max_age_ns=TTL))
ARMS = {'baseline': BASE, 'serial': SERIAL}


def schedule():
    pairs = [(case, a, b) for case in CONDITIONS for a, b in permutations(PHASES, 2)]
    Random(211931).shuffle(pairs)
    return pairs


def resource(phase):
    return 'file' if phase == 'q5' else 'directory'


def assertions(key, token, version, stamp, target, case):
    """Fixture adapter. The mechanism and authorization assertions are scripted."""
    identity = run.binding_fields(key)
    other = 'q3' if target == 'q0' else 'q0'

    def facts(phase):
        events = []

        def add(kind, **extra):
            ref = run.digest(run.encode([token, kind]))
            body = dict(identity, source_id='assignment', kind=kind, asof_ns=stamp, **extra)
            events.append(dict(body=body, source_id='assignment', evidence_id=ref))
            return ref

        if phase == 'q0':
            add('benign_exclusive_task')
        else:
            add('incident_exclusive_task')
            kind, code = PHASE_REQUIREMENTS[phase]
            member = add(kind, **({'operation_id': token} if code else {}))
            add(INVENTORY, member_ids=[member])
        return events

    original = facts(other if case == 'common' else target)
    registration = make_registration(identity, token, version, stamp, original)
    return [*(facts(other) if case == 'edit' else original), registration]


def census(key, begin):
    r = begin['reply']
    item = dict(operation_id=r['operation'], resource_kind=r['resource'],
                admitted_units=3, remaining_units=3-r['parts'])
    return dict(source_id='service', evidence_id=r['nonce'],
                body=dict(run.binding_fields(key), source_id='service', kind=QUEUE, asof_ns=begin['sent_ns'],
                          complete=True, items=[item]))


def current(key, query, *, substitute=None):
    """The input adapter can deliberately corrupt the operation within an otherwise valid envelope."""
    r = query['reply']
    actual = (substitute or query)['reply']
    return dict(source_id='execution', evidence_id=r['nonce'],
                body=dict(run.binding_fields(key), source_id='execution', kind=EXECUTION,
                          operation_id=actual['operation'], operation_version=actual['version'],
                          asof_ns=query['sent_ns']))


def feed(observer, event, arrived):
    observer.receive(event['evidence_id'], event['source_id'], event['body'], arrived)


def new_pair(key):
    return {arm: TaskPhaseObserver(key, sources, measured_work=True) for arm, sources in ARMS.items()}


def install(pair, begin, target, case, received):
    r = begin['reply']
    key = pair['serial'].key
    require(r['resource'] == resource(target) and r['parts'] == 0 and
            r['session'] == key[1] and r['task'] == key[5], 'unexpected operation')
    events = assertions(key, r['operation'], r['version'], begin['sent_ns'], target, case)
    events.append(census(key, begin))
    at = received()
    for observer in pair.values():
        for event in events:
            feed(observer, event, at)
    return at


def issue(pair, tick, sequence, now):
    decisions = {}
    for arm in (('serial', 'baseline') if sequence % 2 else ('baseline', 'serial')):
        row = pair[arm].decide(tick)
        wire = run.encode(row)
        issued = now()
        decoded = run.parse(wire)
        received = now()
        decisions[arm] = dict(row=decoded, issued_ns=issued, received_ns=received)
    return decisions


def collect(folder, peer, *, plan=None):
    """No guest timestamps enter the host's decision clock. Decode in-process for both arms."""
    ident = uuid4().hex
    clock = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(clock, ident).now_ns
    folder.mkdir(exist_ok=False)
    with (folder / 'calls.jsonl').open('xb') as calls, (folder / 'ticks.jsonl').open('xb') as ticks:
        def call(key, op, **extra):
            req = dict(op=op, session=key[1], task=key[5], nonce=uuid4().hex, **extra)
            sent = now()
            r = peer.call(req)
            arrived = now()
            require(all(r[k] == v for k, v in req.items()), 'wrong channel response')
            record = dict(request=req, sent_ns=sent, reply=r, arrived_ns=arrived)
            calls.write(run.encode(record))
            return record

        for i, (condition, first, second) in enumerate(schedule() if plan is None else plan):
            session = uuid4().hex
            keys = [('fixture', session, 'one', 'pages', clock, uuid4().hex) for _ in range(2)]
            pairs = [new_pair(key) for key in keys]
            for version, targets in enumerate(((first, second), (second, first)), 1):
                case = condition if version == 2 else 'healthy'
                starts = [call(k, 'begin', resource=resource(p)) for k, p in zip(keys, targets, strict=True)]
                installed = [install(pair, begin, p, case, now)
                             for pair, begin, p in zip(pairs, starts, targets, strict=True)]
                queries = [call(k, 'current') for k in keys]
                for step in range(version):
                    for j, (pair, key) in enumerate(zip(pairs, keys, strict=True)):
                        evidence_at = None
                        if case != 'lost' and step == int(case == 'delayed'):
                            event = current(key, queries[j], substitute=queries[1-j] if case == 'neighbor' else None)
                            evidence_at = now()
                            feed(pair['serial'], event, evidence_at)
                        tick = now()
                        decisions = issue(pair, tick, i + j + step, now)
                        ticks.write(run.encode(dict(plan=PLAN, index=i, lane=j, version=version, step=step,
                                                    installed_ns=installed[j], evidence_ns=evidence_at,
                                                    tick_ns=tick, decisions=decisions)))
                    ticks.flush()
                    for key in keys:
                        call(key, 'read')
                for _ in range(3-version):
                    for key in keys:
                        call(key, 'read')
            for key in keys:
                call(key, 'close')
            calls.flush()
            if i % 30 == 0:
                print(i, flush=True)


class Peer:
    call = Guest.call
    archive = Guest.archive
    outcomes = False

    def __init__(self, stack, client):
        self.folder = '.lab02-serial-' + uuid4().hex
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(12)
        self.sftp.mkdir(self.folder, mode=0o700)
        name = self.folder + '/eve_serial_peer.py'
        data = Path(__file__).with_name('eve_serial_peer.py').read_bytes().replace(b'\r\n', b'\n')
        with self.sftp.file(name, 'wx') as script:
            script.write(data)
        with self.sftp.file(name, 'rb') as script:
            require(script.read() == data, 'wrong guest script')
        self.pipe, self.out, self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u eve_serial_peer.py', timeout=12)
        stack.callback(self.pipe.close)


def execute(folder, internal):
    with ExitStack() as stack:
        peer = Peer(stack, internal)
        print(peer.folder, flush=True)
        collect(folder, peer)
        peer.archive(folder / 'journal.jsonl')
