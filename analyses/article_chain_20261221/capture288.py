"""Paired delivery experiment on passive archived events, without label access."""
from base64 import b64encode, b64decode
from collections import Counter
from itertools import product
import json
from pathlib import Path
import sys
import zlib

import capture287 as old
from capture287 import HERE, a, b, base, check, f, verify_or_write
from phase_client_history_copy import Envelope, Sender, Receiver

DEST = HERE/'forecasts288.json'
LOCK = '81003de3bd4cc02f4c8c1dff6e28b86c3bf053086e758b0b075593376cfbbebf'
POLICIES = ('opening', 'previous')


def pins():
    check(a.c.digest(old.DEST) == LOCK)
    paths = (Path(__file__), HERE/'PLAN288.md', old.DEST,
             a.LAB/'phase_client_history_copy.py')
    return old.pins() | {p.name: a.c.digest(p) for p in paths}


def encoded(notes, mode):
    sender = Sender(mode)
    packets = {}
    for row in notes:
        packets[row.token] = sender.send(row)
    return packets


def compare(stream, packets, mode, setup, *, no_history=False):
    """Select envelopes via the retained rows. No caller receives the sender buffer."""
    receiver = Receiver(mode)
    model = base.ScopedExchange(*setup)
    history = {}
    stats = Counter()
    outputs = []
    tick = -1
    for at, q, marks, notice, change, batch in stream:
        check(len(marks) == len(batch))
        if at != tick:
            carriers = tuple(Envelope(n, None) if no_history else packets[n.token] for n in batch)
            check(all(p.row == n for p,n in zip(carriers, batch, strict=True)))
            stats['carriers'] += len(carriers)
            stats['copies'] += sum(p.copy is not None for p in carriers)
            seen, notes = receiver.release(at, carriers)
            tick = at
        else:
            check(not marks and not batch)
            seen, notes = (), ()
        mask = model.chain(at, q, seen, notes=notes, notice=notice,
                           change=change, proof=history.get(q.before)).grouped
        check(not model.broken and 1 <= mask <= 63)
        outputs.append(mask)
        result, witness, size, verified = next(stream)
        receiver.close(at, q, result)
        ticket = model.close(result, witness, size=size, access_source=verified)
        check(not model.broken)
        if q.before != result.after:
            history.pop(q.before, None)
            history[result.after] = ticket
    stats['recovered'] = receiver.recovered
    check(stats['recovered'] <= stats['copies'])
    return bytes(outputs), stats


def pack(values):
    raw = b''.join(values)
    check(len(raw) and len(raw) == 3*len(values[0]))
    return b64encode(zlib.compress(raw, 9)).decode('ascii'), len(raw)//3, a.pin(raw)


def unpack(entry):
    encoded_rows, n, digest = entry
    raw = zlib.decompress(b64decode(encoded_rows, validate=True))
    check(a.pin(raw) == digest and len(raw) == n*3 and 1 <= min(raw) <= max(raw) <= 63)
    return raw[:n], raw[n:2*n], raw[2*n:]


def monitor_rows(pattern, option, start, step, n):
    # Client before a channel loss. No missing packet is created at the receiver.
    stream = old.routine(pattern, option, start, step, n)
    for _, _, _, _, _, batch in stream:
        yield from batch
        next(stream)


def controls(prior, setup):
    results = {}
    for option, pattern, step in product(old.OPTIONS, old.PATTERNS, old.STEPS):
        name = f'monitor/{option}/{pattern}/{step}'
        before = old.unpack(prior[name])[0]
        arms = [before]
        for mode in POLICIES:
            masks = []
            for start,n in product((0,1), (2,4,8,16,32)):
                # The single-service control also drops the first client record.
                # Client notes contain no service field.
                rows = monitor_rows(pattern, 'intact', start, step, n)
                packets = encoded(rows, mode)
                stream = old.routine(pattern, option, start, step, n)
                actual, _ = compare(stream, packets, mode, setup)
                masks.append(actual)
            arms.append(b''.join(masks))
        if option in ('intact','silent'):
            check(arms[0] == arms[1] == arms[2])
        results[name] = pack(arms)
    return results


def capture(root):
    stamp = pins()
    doc = json.loads(old.DEST.read_bytes())
    check(doc['pins'] == old.pins())
    prior = doc['records']
    setup = f.model()
    monitors = controls(doc['controls'], setup)
    records, counts, overhead = {}, {}, {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        # Encode on client history only, before choosing a loss pattern.
        packets = {m: encoded(f.t.notes(rec['clients'],0,'both'), m) for m in POLICIES}
        overhead[i] = {m: sum(p.copy is not None for p in out.values()) for m,out in packets.items()}
        overhead[i]['sent'] = len(rec['clients'])
        # Remove the opening at source before encoding any report. No envelope
        # can repeat it. Count the resulting disagreement with service openings.
        source = b.without_opening(rec)
        absent = set(packets['opening']) - {r['actual_response_binding']['request_id'] for r in source}
        overhead[i]['source_absent'] = len(absent)
        sender = Sender('opening')
        prefix = 0
        for row in f.t.notes(source,0,'both'):
            try:
                envelope = sender.send(row)
            except ValueError as exc:
                check(str(exc) == 'invalid client history')
                break
            check(envelope.copy is None or envelope.copy.token not in absent)
            prefix += 1
        overhead[i]['source_prefix'] = prefix
        overhead[i]['source_rejected'] = int(prefix != len(source))
        for mode in b.MODES:
            key = f'{i}/{mode}'
            before = old.unpack(prior.pop(key))[0]
            values = [before]
            counts[key] = {}
            for policy in POLICIES:
                masks, totals = compare(base.archive(rec,i,mode), packets[policy], policy, setup)
                if totals['recovered'] == 0:
                    check(masks == before)
                if mode in ('clean', 'silent'):
                    check(totals['recovered'] == 0)
                values.append(masks)
                counts[key][policy] = totals
            # Negative control with redundancy disabled, not an estimate of
            # missingness at the source. Test missing source openings separately.
            if mode in ('clean','silent','opening'):
                no_copy, stats = compare(base.archive(rec,i,mode), {}, 'opening',
                                         setup, no_history=True)
                check(no_copy == before and not stats['recovered'])
            records[key] = pack(values)
        print('finished', i, flush=True)
    check(not prior and len(records) == 12*195 and stamp == pins())
    return dict(pins=stamp, records=records, counts=counts, overhead=overhead,
                controls=monitors, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)>2))
