"""One private channel. Only a fixed arithmetic interpreter and synthetic work."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import os
import time
from time import monotonic_ns as clock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import phase_prepared_result as m
import phase_bound_result as model


def check(ok):
    if not ok:
        raise ValueError('invalid synthetic record')


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False).encode('ascii')


def digest(value):
    return sha256(encode(value)).hexdigest()


def freeze(value):
    return tuple(map(freeze, value)) if type(value) is list else value


def program(raw):
    scope, order, trees, out = freeze(raw)
    return m.Program(m.Scope(*scope), order, trees, out)


def value(node, row):
    if type(node) is str:
        return row['xyz'.index(node)]
    op, left, right = node
    a, b = value(left, row), value(right, row)
    if op == '+':
        return a+b
    if op == '-':
        return a-b
    check(op == '*')
    return a*b


def identity(nonce):
    check(sys.platform.startswith('linux') and len(nonce) == 32)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text('ascii').strip()
    check(len(boot) == 36 and 'CLOCK_MONOTONIC' in time.get_clock_info('monotonic').implementation)
    # Older Linux kernels lack time namespaces. Both processes must agree.
    ns = Path('/proc/self/ns/time')
    namespace = os.readlink(str(ns)) if ns.is_symlink() else None
    check(clock() <= time.clock_gettime_ns(time.CLOCK_MONOTONIC) <= clock())
    return [digest([nonce, boot, namespace]), digest([nonce, os.getpid()])]


def accept(offer, key, work, proof, live, stamp):
    """No client builds a Prepared capability. The local slot holds the object itself."""
    if not offer or live is not True:
        return 63
    owner, agreed, expires, proposal = offer
    if (owner is not work or not agreed < stamp < expires or not proposal
            or proposal[0] != key or proposal[1] != proof):
        return 63
    return proposal[2]


def run(role):
    check(role in ('source', 'data', 'service', 'exercise'))
    completed = set()
    active = None
    with open('journal.jsonl', 'xb') as f:
        for line in sys.stdin.buffer:
            action, key, payload = json.loads(line)
            parsed = clock()
            check(len(key) == 32 and key not in completed)
            if action == 'prepare':
                check(active is None)
                raw, extra, nonce = payload
                who = identity(nonce)
                current = program(raw)
                ticket = offer = proposal = None
                if role == 'source':
                    prior, prebind = extra
                    if prior is not None:
                        check(prior in (1, 2) and current.scope.generation == 2)
                        old = current if prior == 2 else current._replace(
                            scope=current.scope._replace(generation=prior))
                        start = clock()
                        ticket = model.bind(old, start, start + 10**9)
                        check(ticket is not None)
                        if prebind:
                            proposal = [key, digest(old), ticket.valid.roles[3]]
                elif role == 'data':
                    check(len(extra) == 16)
                else:
                    check(extra is None)
                active = key, digest(current)
                response = [active[1], digest(extra), who, proposal, clock()]
            elif action == 'offer':
                check(role == 'exercise' and active and key == active[0] and offer is None)
                check(payload is None or (payload[0] == key and payload[2] in (1,8,32)))
                agreed = clock()
                offer = (current, agreed, agreed+10**9, freeze(payload))
                response = [active[1], digest(payload), agreed]
            else:
                check(action == 'run' and active and key == active[0])
                fingerprint, item, live = payload
                check(fingerprint == active[1])
                if role == 'source':
                    check(item is None)
                    t = clock()
                    forecast = model.select(ticket, current, t, clock())
                    response = [fingerprint, forecast]
                elif role == 'service':
                    check(len(item) == 3 and item[2] is False and len(item[0]) == 4 and len(item[1]) == 7)
                    response = [fingerprint, digest(item), item, parsed, clock()]
                elif role == 'data':
                    check(item is None)
                    response = [fingerprint, extra]
                else:
                    check(len(item) == 16)
                    local = None
                    if offer is not None:
                        t = clock()
                        answer = accept(offer, key, current, fingerprint, live, t)
                        local = [t, answer, clock()]
                    else:
                        check(live is None)
                    first = clock()
                    output = [value(current.reduction, tuple(value(x, row) for x in current.transforms))
                              for row in item]
                    done = clock()
                    response = [fingerprint, digest(item), output, parsed, first, done, local]
                completed.add(key)
                active = None
            record = encode([action, key, response]) + b'\n'
            f.write(record)
            f.flush()
            if role == 'service' and action == 'run':
                # Stamp only after the actual forecast record has been flushed.
                receipt = encode(['flushed', key, clock()]) + b'\n'
                f.write(receipt)
                f.flush()
                record += receipt
            sys.stdout.buffer.write(record)
            sys.stdout.buffer.flush()
        check(active is None)


if __name__ == '__main__':
    run(sys.argv[1])
