"""Local arithmetic audit and passive observation on a single IPC connection."""
from hashlib import sha256
import secrets
from time import perf_counter_ns as now, sleep

MODES = ('normal', 'no_task', 'no_port', 'lost', 'wrong_task', 'wrong_port',
         'both_wrong', 'old_task')
ARMS = ('connection', 'position', 'task', 'port', 'agree')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def executor(pipe):
    records = []
    pipe.send('ready')
    for _ in range(24):
        key, function, waits = pipe.recv()
        for delay, hold in waits:
            pipe.recv()
            sleep(delay/1000)
            call = secrets.token_hex(12)
            begin = now()
            pipe.send((call, key))
            response, raw = pipe.recv()
            recv = now()
            check(response == call and len(raw) == 4096)
            sleep(hold/1000)
            used = now()
            if function == 'sum':
                value = sum(raw)
            elif function == 'weighted':
                value = sum(i*x for i, x in enumerate(raw, 1))
            else:
                raise ValueError('arithmetic')
            end = now()
            records.append(dict(call=call, begin=begin, recv=recv, used=used, end=end,
                                value=value, digest=sha256(raw).hexdigest(), action=function))
            pipe.send('next')
    # The audit is returned only after all responses to both tasks are fixed.
    pipe.recv()
    pipe.send(records)
    pipe.close()


def infer(registry, position, task, port):
    # The planner's list order is used *only* for the position baseline.
    direct = task if task in registry.values() else None
    mapped = registry.get(port)
    return [None, list(registry.values())[position], direct, mapped,
            direct if direct == mapped else None]


def alternatives(registry, old, position, task, port):
    check(registry[port] == task and len(registry) == 2)
    peer, = [p for p in registry if p != port]
    cases = ((task, port), (None, port), (task, None), (None, None),
             (registry[peer], port), (task, peer), (registry[peer], peer), (old.get(port), port))
    return {name: infer(registry, position, t, p) for name, (t, p) in zip(MODES, cases, strict=True)}


def service(pipe, filename):
    # No worker audit data or outcome labels are available to this process.
    old, observations = {}, []
    pipe.send('ready')
    for _ in range(24):
        registry = dict(pipe.recv())
        installed = now()
        pipe.send(installed)
        for _ in range(4):
            pending = []
            for position in range(2):
                call, task, port = pipe.recv()
                entered = now()
                choices = alternatives(registry, old, position, task, port)
                registered = now()
                pending.append(dict(call=call, task=task, port=port, choices=choices,
                                    entered=entered, registered=registered))
            # The barrier controls overlap only. Even the first decision is
            # already fixed before the second packet is read on this channel.
            for record in pending:
                read_at = now()
                with open(filename, 'rb') as src:
                    payload = src.read(4096)
                done = now()
                pipe.send((record['call'], payload))
                record.update(read_at=read_at, done=done)
                observations.append(record)
        old = registry
    pipe.recv()
    pipe.send(observations)
    pipe.close()
