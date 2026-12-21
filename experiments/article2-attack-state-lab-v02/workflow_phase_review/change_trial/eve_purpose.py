"""One recipient, two concurrent same-resource jobs. No phase label at the observer."""
from contextlib import ExitStack
from pathlib import Path
from random import Random
import stat
import sys
from uuid import uuid4

from . import run
from .eve_transport import Guest
from .eve_purpose_peer import valid
from ..evaluate import require
from ..task_purpose import estimate, permits_test_part

PLAN = '851da4ccf2e7a96a9e11e06f9acc26667a63ee4b'
CASES = ('direct', 'swapped', 'foreign', 'missing', 'lost', 'both', 'deferred', 'common')
POLICIES = ('control', 'declaration', 'agreement')
MS = run.MS
BUDGET = 250 * MS
TTL = 500 * MS


def schedule():
    rng = Random(211903)
    for block in (1, 2):
        pairs = [(block, case, resource, policy) for case in CASES for resource in ('directory', 'file')
                 for policy in POLICIES]
        rng.shuffle(pairs)
        yield from pairs


def placement(case):
    return 'both' if case in ('common', 'both') else 'deferred' if case == 'deferred' else 'direct'


def observed(reservations, lane, case, probe):
    # This is the measurement fault adapter. No condition is an estimator input.
    record = reservations[lane]
    if case == 'foreign':
        record = reservations[1-lane]
    elif case in ('common', 'swapped'):
        record = dict(record, stream=reservations[1-lane]['stream'])
    elif case == 'missing':
        record = None
    return record, None if case == 'lost' else probe


def judge(request, reservation, probe, challenge, start, admitted, asked, available, tick):
    return estimate(request, reservation, probe, challenge=challenge, start=start, admitted=admitted,
                    asked=asked, available=available, tick=tick, ttl=TTL)


def authorized(row, now):
    return (row['policy'] == 'control' or
            permits_test_part(row['decision'], row['request'], row['policy'], row['received_ns'],
                              row['start_ns'] + BUDGET, now))


def send_part(row, part, now, source, receiver, *, check=authorized):
    req = row['request']
    query = {key: req[key] for key in ('session', 'task', 'operation', 'resource')}
    query.update(nonce=uuid4().hex, part=part)
    started = now()
    if not check(row, started):
        return dict(started_ns=started, status='held')
    response = source.call(query)
    data = response.pop('data')
    read = now()
    require(response['role'] == 'source' and response['sha256'] == run.digest(bytes.fromhex(data))
            and all(response[k] == v for k, v in query.items()), 'source identity or content mismatch')
    sent = now()
    if not check(row, sent):
        return dict(started_ns=started, source=response, read_ns=read, sent_ns=sent, status='expired_after_read')
    receipt = receiver.call(dict(op='deliver', **req, nonce=query['nonce'], part=part, data=data))
    end = now()
    require(all(receipt[k] == v for k, v in req.items()) and receipt['nonce'] == query['nonce']
            and receipt['part'] == part and receipt['sha256'] == response['sha256'], 'receipt mismatch')
    return dict(started_ns=started, source=response, read_ns=read, sent_ns=sent,
                sink=receipt, arrived_ns=end, status='sent')


def collect(folder, source, receiver, probe, design=None):
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain, ident).now_ns
    folder.mkdir(exist_ok=False)
    with (folder / 'raw.jsonl').open('xb') as log, (folder / 'frozen.jsonl').open('xb') as frozen:
        jobs = design.schedule() if design else schedule()
        for index, (block, case, resource, policy) in enumerate(jobs):
            session = uuid4().hex
            mode = design.placement(case) if design else placement(case)
            size, count = design.GROUPS[block] if design else (2, 1)
            params = dict(retain_count=count) if design else {}
            tasks = [uuid4().hex for _ in range(size)]
            operations = [uuid4().hex for _ in range(size)]
            start = now()
            result = receiver.call(dict(op='enroll', session=session, mode=mode, resource=resource,
                                        tasks=tasks, operations=operations, **params))
            admitted = now()
            require(len(result['requests']) == len(result['reservations']) == size, 'incomplete registration')
            rows = []
            for lane in range(size):
                req = result['requests'][lane]
                require(req['task'] == tasks[lane] and req['operation'] == operations[lane]
                        and req['resource'] == resource and req['session'] == session, 'wrong enrollment')
                challenge = uuid4().hex
                asked = now()
                answer = probe.call(dict(req, challenge=challenge))
                available = now()
                rows.append(dict(plan=design.PLAN if design else PLAN, clock=domain, block=block, pair=index, lane=lane, condition=case,
                                 mode=mode, policy=policy, request=req, challenge=challenge, probe=answer,
                                 reservation=result['reservations'][lane], start_ns=start, admitted_ns=admitted,
                                 asked_ns=asked, available_ns=available))
            run.wait_until(now, start + 100 * MS)
            for lane, row in enumerate(rows):
                if design:
                    tick = now()
                    wire = run.encode(design.decide(rows, lane, tick))
                else:
                    record, answer = observed(result['reservations'], lane, case, row['probe'])
                    tick = now()
                    wire = run.encode(judge(row['request'], record, answer, row['challenge'], start, admitted,
                                            row['asked_ns'], row['available_ns'], tick))
                issued = now()
                decision = run.parse(wire)
                received = now()
                row.update(tick_ns=tick, decision=decision, issued_ns=issued, received_ns=received)
                frozen.write(run.encode(row))
                row.update(parts=[], attempts=[])
            frozen.flush()
            for part in (1, 2, 3):
                for row in rows:
                    if len(row['parts']) != part-1:
                        continue
                    event = send_part(row, part, now, source, receiver)
                    row['attempts'].append(dict(at_ns=event['started_ns'], status=event['status']))
                    if event['status'] == 'sent':
                        row['parts'].append(event)
                    if event['status'] == 'expired_after_read':
                        row['undelivered'] = event
            closing = now()
            require(receiver.call(dict(op='close', session=session)) == {'closed': True}, 'missing closure')
            closed = now()
            for row in rows:
                log.write(run.encode(dict(row, closing_ns=closing, closed_ns=closed)))
            log.flush()
            print(index, case, resource, policy, flush=True)


class Peer:
    call = Guest.call

    def __init__(self, stack, client, sftp, work, name, *, prefix=False):
        require(name in ('peer', 'probe'), 'invalid profile')
        filename = ('eve_prefix_' if prefix else 'eve_purpose_') + name + '.py'
        data = Path(__file__).with_name(filename).read_bytes().replace(b'\r\n', b'\n')
        location = work + '/' + filename
        with sftp.file(location, 'wx') as script:
            script.write(data)
        with sftp.file(location, 'rb') as script:
            require(script.read() == data, 'peer copy mismatch')
        self.pipe, self.out, self.err = client.exec_command(
            f'cd {work} && umask 077 && python3 -I -B -u {filename}', timeout=12)
        stack.callback(self.pipe.close)

    def finish(self):
        self.pipe.close()
        require(self.out.read() == b'' and self.err.read() == b''
                and self.out.channel.recv_exit_status() == 0, 'peer exit failure')


def execute(folder, dmz, internal, *, design=None, prefix_trial=None):
    """Both SSH clients must already be authenticated with independently pinned host keys."""
    require(dmz.get_transport().get_remote_server_key() != internal.get_transport().get_remote_server_key(),
            'shared key across guests')
    with ExitStack() as stack:
        source = Guest(stack, dmz, 'source')
        files = stack.enter_context(internal.open_sftp())
        files.get_channel().settimeout(12)
        work = '.lab02-use-' + uuid4().hex
        files.mkdir(work, mode=0o700)
        receiver = Peer(stack, internal, files, work, 'peer', prefix=prefix_trial is not None)
        probe = Peer(stack, internal, files, work, 'probe', prefix=prefix_trial is not None)
        print(source.folder, work, flush=True)
        if prefix_trial is None:
            collect(folder, source, receiver, probe, design)
        else:
            prefix_trial(folder, source, receiver, probe)
        probe.finish()
        receiver.finish()
        source.archive(folder / 'source.jsonl')
        for name in ('enroll', 'probe', 'journal', 'final'):
            with files.file(f'{work}/{name}.jsonl', 'rb') as f, (folder / (name+'.jsonl')).open('xb') as out:
                out.write(f.read())
        require(not files.listdir(work + '/staging'), 'unclosed slot')
        with (folder / 'stored.jsonl').open('xb') as out:
            for name in sorted(files.listdir(work + '/retained')):
                path = work + '/retained/' + name
                require(valid(name) and stat.S_ISREG(files.lstat(path).st_mode), 'foreign object')
                with files.file(path, 'rb') as f:
                    data = f.read(193)
                require(len(data) <= 192, 'unexpected object size')
                out.write(run.encode(dict(operation=name, bytes=len(data), sha256=run.digest(data))))
