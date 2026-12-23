"""Local readback timing for sealed claim74 packets. No guest or network access."""
from hashlib import sha256
from pathlib import Path
from random import Random
from time import get_clock_info, perf_counter_ns as now
from types import MappingProxyType
import gzip
import json
import platform


CLAIM = Path(__file__).resolve().parents[1]
PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
ROUNDS = 40
SEED = 74076
SOURCES = ('continuation63/guest63.py', 'relations66/guest66.py',
           'response67/guest67.py', 'consumer69/work69.py',
           'accept70/guest70.py', 'claim74/worker74.py')
LAB = CLAIM.parents[2] / 'experiments' / 'article2-attack-state-lab-v02'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def wire(value):
    # continuation63/guest63.py, including the terminating line break.
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
            + '\n').encode()


def answer(phases=PHASES, reason='outside_exercise'):
    # workflow_phase_review/task_properties.py
    return dict(phases=[q for q in PHASES if q in phases], reason=reason,
                automatic_defender_action_authorized=False)


def prepare():
    # Entire response alphabet of worker74.Observer.put, not a frequency cache.
    entries = {}
    for mask in range(1 << len(PHASES)):
        phases = tuple(q for i, q in enumerate(PHASES) if mask & (1 << i))
        entries['bounded', phases] = wire(dict(bounded=answer(phases, 'bounded')))
    entries['uncertain', PHASES] = wire(dict(bounded=answer(reason='uncertain')))
    return MappingProxyType(entries)


def frozen(answers, table):
    require(type(answers) is dict and len(answers) == 1 and 'bounded' in answers,
            'unexpected envelope')
    body = answers['bounded']
    require(type(body) is dict and len(body) == 3
            and body.get('automatic_defender_action_authorized') is False
            and type(body.get('phases')) is list and type(body.get('reason')) is str,
            'unexpected contents')
    payload = table.get((body['reason'], tuple(body['phases'])))
    require(payload is not None, 'unsupported response')
    return payload


def readback(encoded):
    # Same per-delivery work as relations66/guest66.consume, never cached.
    ack = digest(encoded)
    require(wire(json.loads(encoded)) == encoded, 'noncanonical packet')
    return ack


def consume(answers, table=None):
    issued = now()
    encoded = wire(answers) if table is None else frozen(answers, table)
    ack = readback(encoded)
    packet = dict(answers=answers, issued=issued, received=now(), ack=ack)
    return packet, encoded


def check_rejections(table):
    full = dict(bounded=answer(reason='uncertain'))
    require(frozen(full, table) == wire(full), 'uncertainty packet')
    for bad in (dict(full, extra=False),
                dict(bounded=dict(full['bounded'], automatic_defender_action_authorized=True)),
                dict(bounded=dict(full['bounded'], extra=1)),
                dict(bounded=answer(('q1',), 'uncertain')),
                dict(bounded=dict(full['bounded'], phases=['q0', 'q0']))):
        try:
            consume(bad, table)
        except ValueError:
            continue
        raise ValueError('bad packet accepted')
    try:
        readback(wire(full) + b' ')
    except ValueError:
        return
    raise ValueError('noncanonical bytes accepted')


def load():
    pins = json.loads((CLAIM / 'hashes.json').read_bytes())['full']
    raw = {p.stem: gzip.decompress(p.read_bytes()) for p in (CLAIM / 'full').glob('*.gz')}
    require({k: digest(v) for k, v in raw.items()} == pins, 'archive digest')
    require(json.loads(raw['finish.json'])['observed'] == pins['observed.jsonl'],
            'observation seal')
    plan = json.loads(raw['plan.json'])
    sources = {Path(p).name: CLAIM.parent / p for p in SOURCES}
    for name in ('task_properties', 'task_continuation'):
        key = 'workflow_phase_review/' + name + '.py'
        sources[key] = LAB / key
    for name, path in sources.items():
        require(digest(path.read_bytes().replace(b'\r\n', b'\n')) == plan['code']['guest'][name],
                'guest code differs from archive: ' + name)
    rows = raw['observed.jsonl'].splitlines()
    require(len(rows) == 1920, 'batch size')
    for n, (cfg, draw, raw_row) in enumerate(zip(plan['plan'], plan['rolls'], rows, strict=True)):
        event = json.loads(raw_row)
        updates = event['measured']['updates']
        require(n == event['index'] and len(updates) == 2 and draw[0] in (0, 1), 'pair')
        for side, obs in enumerate(updates):
            yield obs['answers'], obs['ack'], cfg[3] == 'open' and side == draw[0]


def verify(records, table):
    sample = []
    counts = {}
    for original, ack, primary_open in records:
        raw = wire(original)
        body = original['bounded']
        rebuilt = dict(bounded=answer(body['phases'], body['reason']))
        for codec in (None, table):
            packet, sent = consume(rebuilt, codec)
            require(sent == raw and packet['answers'] == original and packet['ack'] == ack,
                    'byte or acknowledgement mismatch')
            require(set(packet) == {'answers', 'issued', 'received', 'ack'}, 'output schema')
        if primary_open:
            sample.append((rebuilt, raw, ack))
            phases = ','.join(body['phases'])
            counts[phases] = counts.get(phases, 0) + 1
    require(len(records) == 3840 and len(sample) == 640, 'sample size')
    require(counts == {'q0,' + q: 128 for q in PHASES[1:]}, 'response frequencies')
    return sample, counts


def quantiles(values):
    seq = sorted(values)
    return {f'p{p}': seq[(p * len(seq) + 99) // 100 - 1] for p in (5, 50, 95, 99)}


def compare(sample, table):
    # Balanced within each task, including order. Both paths use the same object.
    rng = Random(SEED)
    values = [[], []]
    deltas = []
    by_pass = []
    for trial in range(-2, ROUNDS):
        order = list(range(len(sample)))
        rng.shuffle(order)
        diff = []
        for i in order:
            payload, expected, ack = sample[i]
            first = (trial + i) % 2
            packets = [None, None]
            for arm in (first, 1 - first):
                packets[arm] = consume(payload, table if arm else None)
            elapsed = []
            for arm, (packet, raw) in enumerate(packets):
                require(raw == expected and packet['ack'] == ack, 'timed output mismatch')
                duration = packet['received'] - packet['issued']
                require(duration >= 0, 'clock reversal')
                elapsed.append(duration)
                if trial >= 0:
                    values[arm].append(duration)
            if trial >= 0:
                diff.append(elapsed[0] - elapsed[1])
        if trial >= 0:
            deltas.extend(diff)
            by_pass.append(quantiles(diff)['p50'])
    require(len(deltas) == ROUNDS * len(sample), 'pair count')
    return dict(pairs=len(deltas), wire_ns=quantiles(values[0]), frozen_ns=quantiles(values[1]),
                paired_wire_minus_frozen_ns=quantiles(deltas),
                pass_median_difference_ns=quantiles(by_pass),
                faster=sum(x > 0 for x in deltas), tied=deltas.count(0),
                slower=sum(x < 0 for x in deltas))


def main():
    before = now()
    table = prepare()
    setup = now() - before
    check_rejections(table)
    records = list(load())
    sample, counts = verify(records, table)
    outcome = dict(python=platform.python_version(), system=platform.system(),
                   machine=platform.machine(), timer=get_clock_info('perf_counter').implementation,
                   reference_packets=len(records), byte_matches_per_arm=len(records),
                   acknowledgement_matches_per_arm=len(records),
                   cache_entries=len(table), payload_bytes=sum(map(len, table.values())),
                   cache_setup_once_ns=setup, warmup_passes=2, measured_passes=ROUNDS,
                   seed=SEED, open_primary=len(sample), distribution=counts,
                   local_consume=compare(sample, table))
    print(json.dumps(outcome, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
