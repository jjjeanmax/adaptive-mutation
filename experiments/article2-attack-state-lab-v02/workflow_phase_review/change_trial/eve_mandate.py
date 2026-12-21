"""Paired passive observation with a grant ledger on a different host from the reader."""
from contextlib import ExitStack
from pathlib import Path
from random import Random
import sys
from uuid import uuid4

from . import eve_serial as s, run
from ..evaluate import require
from ..task_mandate import GRANT, CHECK
from ..task_replay import TaskPhaseObserver

PLAN = '9c3ce63774bb9e316bb5055fbda8bc19a2ec93b7'
CASES = ('healthy', 'missing', 'delayed', 'neighbor')
RESOURCES = ('directory', 'file')
SOURCES = dict(s.SERIAL, mandate=dict(kinds=[GRANT, CHECK], max_age_ns=s.TTL))
ARMS = ('serial', 'scoped')


def schedule():
    rng = Random(211951)
    for _ in range(10):
        cases = [(c, r) for c in CASES for r in RESOURCES]
        rng.shuffle(cases)
        yield from cases


def pair(key):
    return {name: TaskPhaseObserver(key, registry, measured_work=True)
            for name, registry in zip(ARMS, (s.SERIAL, SOURCES), strict=True)}


def entitlement(key, call):
    # A transport adapter passes the task's own binding. A substituted lookup
    # retains the foreign operation and ticket, never the intended values.
    reply = call['reply']
    lookup = reply['op'] == 'lookup'
    body = dict(run.binding_fields(key), source_id='mandate', kind=CHECK if lookup else GRANT,
                asof_ns=call['sent_ns'], operation_version=reply['version'],
                ticket=reply['ticket'], resource_kind=reply['scope'])
    if lookup:
        body['operation_id'] = reply['operation']
    return dict(body=body, source_id='mandate', evidence_id=reply['nonce'])


def install(observers, key, grant, begin, current, now):
    for obs in observers.values():
        if obs.mandates is not None:
            s.feed(obs, entitlement(key, grant), grant['arrived_ns'])
    r = begin['reply']
    # The same routine assertion regardless of the grant or the operation.
    facts = s.assertions(key, r['operation'], r['version'], begin['sent_ns'], 'q0', 'healthy')
    batch = [*facts, s.census(key, begin), s.current(key, current)]
    installed = now()
    for obs in observers.values():
        for f in batch:
            s.feed(obs, f, installed)
    return installed


def feed_lookup(observers, key, checks, lane, case, arrived):
    source = checks[1-lane if case == 'neighbor' else lane]
    s.feed(observers['scoped'], entitlement(key, source), arrived)


def ready(case, step):
    return case != 'missing' and step == int(case == 'delayed')


def collect(folder, reader, ledger, *, plan=None):
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain, boot).now_ns
    folder.mkdir(exist_ok=False)
    with (folder / 'calls.jsonl').open('xb') as calls, (folder / 'grants.jsonl').open('xb') as grants, (
            folder / 'ticks.jsonl').open('xb') as ticks:
        def call(key, op, **extra):
            req = dict(op=op, session=key[1], task=key[5], nonce=uuid4().hex, **extra)
            authority = op in ('issue', 'lookup')
            sent = now()
            reply = (ledger if authority else reader).call(req)
            record = dict(request=req, sent_ns=sent, reply=reply, arrived_ns=now())
            require(all(reply[k] == v for k, v in req.items()), 'wrong service response')
            (grants if authority else calls).write(run.encode(record))
            return record

        for i, (case, first) in enumerate(schedule() if plan is None else plan):
            session = uuid4().hex
            keys = [('fixture', session, 'one', 'pages', domain, uuid4().hex) for _ in range(2)]
            pairs = [pair(key) for key in keys]
            for version, resource in enumerate((first, RESOURCES[1-RESOURCES.index(first)]), 1):
                tickets = [call(k, 'issue', version=version) for k in keys]
                starts = [call(k, 'begin', resource=resource) for k in keys]
                running = [call(k, 'current') for k in keys]
                checks = [call(k, 'lookup', version=version, ticket=tickets[j]['reply']['ticket'],
                               operation=starts[j]['reply']['operation']) for j, k in enumerate(keys)]
                installed = [install(pairs[j], key, tickets[j], starts[j], running[j], now)
                             for j, key in enumerate(keys)]
                for step in (0, 1):
                    if step:
                        for j, key in enumerate(keys):
                            for obs in pairs[j].values():
                                s.feed(obs, s.census(key, reads[j]), reads[j]['arrived_ns'])
                    for j, key in enumerate(keys):
                        arrival = None
                        if ready(case, step):
                            arrival = now()
                            feed_lookup(pairs[j], key, checks, j, case, arrival)
                        tick = now()
                        wire = run.encode({arm: obs.decide(tick) for arm, obs in pairs[j].items()})
                        issued = now()
                        decisions = run.parse(wire)
                        received = now()
                        ticks.write(run.encode(dict(plan=PLAN, index=i, lane=j, version=version, step=step,
                                                    installed_ns=installed[j], available_ns=arrival, tick_ns=tick, issued_ns=issued,
                                                    received_ns=received, decisions=decisions)))
                    ticks.flush()
                    reads = [call(key, 'read') for key in keys]
                for key in keys:
                    call(key, 'read')
            for key in keys:
                call(key, 'close')
            for stream in (calls, grants):
                stream.flush()
            if (i+1) % 20 == 0:
                print(i+1, 'sessions', flush=True)


class Ledger:
    call = s.Peer.call
    archive = s.Peer.archive
    outcomes = False
    script_name = 'eve_mandate_peer.py'

    def __init__(self, stack, client):
        self.folder = '.lab02-mandate-' + uuid4().hex
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(12)
        self.sftp.mkdir(self.folder, mode=0o700)
        name = self.folder + '/' + self.script_name
        data = Path(__file__).with_name(self.script_name).read_bytes().replace(b'\r\n', b'\n')
        with self.sftp.file(name, 'wx') as script:
            script.write(data)
        with self.sftp.file(name, 'rb') as script:
            require(script.read() == data, 'wrong ledger program')
        self.pipe, self.out, self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u {self.script_name}', timeout=12)
        stack.callback(self.pipe.close)


def execute(folder, dmz, internal):
    first, second = [c.get_transport().get_remote_server_key().asbytes() for c in (dmz, internal)]
    require(first != second, 'two distinct registered peers required')
    with ExitStack() as stack:
        reader, ledger = s.Peer(stack, internal), Ledger(stack, dmz)
        print(reader.folder, ledger.folder, flush=True)
        collect(folder, reader, ledger)
        reader.archive(folder / 'journal.jsonl')
        ledger.archive(folder / 'mandates.jsonl')
