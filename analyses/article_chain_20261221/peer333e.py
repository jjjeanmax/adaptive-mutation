"""One private channel. Only a fixed arithmetic interpreter and synthetic work."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import perf_counter_ns as clock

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


def run(role):
    check(role in ('source', 'data', 'service', 'exercise'))
    completed = set()
    active = None
    with open('journal.jsonl', 'xb') as f:
        for line in sys.stdin.buffer:
            action, key, payload = json.loads(line)
            check(len(key) == 32 and key not in completed)
            if action == 'prepare':
                check(active is None)
                raw, extra = payload
                current = program(raw)
                ticket = None
                if role == 'source':
                    # The live slot is owned by this process. A change replaces
                    # the original object. Never infer ownership from a reused ID.
                    if extra is not None:
                        check(extra in (1, 2) and current.scope.generation == 2)
                        old = current if extra == 2 else current._replace(
                            scope=current.scope._replace(generation=extra))
                        start = clock()
                        ticket = model.bind(old, start, start + 10**9)
                        check(ticket is not None)
                elif role == 'data':
                    check(len(extra) == 16)
                else:
                    check(extra is None)
                active = key, digest(current)
                response = [active[1], digest(extra)]
            else:
                check(action == 'run' and active and key == active[0])
                fingerprint, item = payload
                check(fingerprint == active[1])
                if role == 'source':
                    check(item is None)
                    t = clock()
                    forecast = model.select(ticket, current, t, clock())
                    response = [fingerprint, forecast]
                elif role == 'service':
                    check(len(item) == 3 and item[2] is False and len(item[0]) == 4 and len(item[1]) == 7)
                    response = [fingerprint, digest(item), item]
                elif role == 'data':
                    check(item is None)
                    response = [fingerprint, extra]
                else:
                    check(len(item) == 16)
                    first = clock()
                    output = [value(current.reduction, tuple(value(x, row) for x in current.transforms))
                              for row in item]
                    response = [fingerprint, digest(item), output, clock()-first]
                completed.add(key)
                active = None
            # This journal entry is flushed before the acknowledgement.
            record = encode([action, key, response]) + b'\n'
            f.write(record)
            f.flush()
            sys.stdout.buffer.write(record)
            sys.stdout.buffer.flush()
        check(active is None)


if __name__ == '__main__':
    run(sys.argv[1])
