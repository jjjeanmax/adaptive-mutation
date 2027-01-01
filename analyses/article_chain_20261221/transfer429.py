"""One-step post-conflict predictions on the known R06 teaching archive.

No network, VM, record output or live timings. With --forecast, stop after
the digest of all selected predictions, before requesting test labels.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from calibration369 import fit, a, safe, digest, require
from calibrate364 import read_set
from phase_request_exclusions import Prefix, Stream

SHIFTS = (None, *range(32))
ARMS = ('base', 'direct', 'wide', 'early', 'fallback', 'cautious')
PIN = 'd496335f9b40158fece7c9449514fcd334afc07c027c716fa8c4a8c4fdc4014c'


def archive(labels):
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest() == a.PINS['r06.z'])
    records = {}
    for j, rec in enumerate(json.loads(zlib.decompress(raw))):
        if rec['split'] != 'held_out_test':
            continue
        lines = ([], [])
        for row in rec['rows']:
            side = ('legit', 'agent').index(row[5])
            op = a.operation(row)
            require(a.request(op)[0] == row[1])
            entry = (op, row[4])
            if labels:
                q = row[6]
                require(type(q) is int and q in range(6) and (side or q == 0))
                entry += (q,)
            lines[side].append(entry)
        records[j] = list(lines)
    require(len(records) == 216)
    # The original 364 reader filters to the fourth record per design cell.
    subset = {}
    for name, j, _, _, _, lines in read_set('labels' if labels else 'test'):
        require(name == 'r06' and lines == records[j] and j not in subset)
        subset[j] = lines
    require(len(subset) == 12)
    return records, subset


def predict(source, table, line, shift):
    stream = Stream(source, table)
    prior = None
    for i, (op, code) in enumerate(line):
        mask = stream.issue(i, *a.request(op))
        require(type(mask) is int and 0 < mask < 64)
        if prior is not None:
            early = 2 if prior != 1 else None
            yield i, prior, (mask, 2, 3, early, early or mask, early or 3)
        visible = shift is None or (i+shift) % 32 >= 4
        stream.finish(code if visible else None)
        prior = mask if code == 409 else None


def independent(source, table, line, shift):
    # Reconstruct the calibration without Stream. Keep separate arrays of
    # predictions and previous conflict positions for a second alignment.
    base = source.stream()
    prefix = Prefix()
    masks = []
    for i, (op, status) in enumerate(line):
        args = (i, *a.request(op))
        raw = base.issue(*args)
        context = prefix.observe(*args, raw)
        masks.append(raw | table.replicated.get(context, 0))
        result = None if shift is not None and (i+shift) % 32 in (0, 1, 2, 3) else status
        prefix.returned(*args, raw, result)
        base.finish(result)
    for j, (_, code) in enumerate(line[:-1]):
        if code == 409:
            old, new = masks[j:j+2]
            yield (j+1, old, (new, 2, 3, 2, 2, 2) if old & 62 else
                   (new, 2, 3, None, new, 3))


def freeze():
    require(a.BASE.drive.upper() == 'F:')
    source, table = fit()
    signature = digest([sorted((repr(k), m) for k, m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    records, subset = archive(False)
    predictions = []
    overview = Counter()
    for j, lines in records.items():
        for side, line in enumerate(lines):
            positions = [i for i, (_, code) in enumerate(line) if code == 409]
            overview.update(calls=len(line), lines=int(bool(line)), conflicts=len(positions),
                            last=int(bool(positions) and positions[-1] == len(line)-1))
            if not positions:
                continue
            # Suffixes after the last eligible comparison cannot affect it.
            prefix = line[:positions[-1]+2]
            for shift in SHIFTS:
                result = list(predict(source, table, prefix, shift))
                require(result == list(independent(source, table, prefix, shift)))
                for i, prior, answers in result:
                    predictions.append((j, side, shift, i, prior, answers))
    require(len(predictions) == (overview['conflicts']-overview['last'])*len(SHIFTS))
    seal = dict(inputs=a.PINS, tables=signature, records=len(records),
                subset=len(subset), overview=overview, arms=ARMS,
                forecasts=digest(predictions), rows=len(predictions))
    return seal, predictions, records, set(subset)


def crosscheck(counts):
    # Independent forward traversal in original interleaving, after the seal.
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest() == a.PINS['r06.z'])
    previous = Counter()
    histogram = Counter()
    checks = Counter()
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split'] != 'held_out_test':
            continue
        pending = {}
        n = 0
        for row in rec['rows']:
            who = row[5]
            if who in pending:
                n += 1
                last = pending.pop(who)
                target = row[6]
                previous[f'q{last}_q{target}'] += 1
                checks[rec['mode']] += 1
                checks['routine' if who == 'legit' else 'other'] += 1
                checks['same' if last == target else 'transition'] += 1
                checks['q'+str(target)] += 1
                checks['another_conflict'] += int(row[4] == 409)
            if row[4] == 409:
                pending[who] = row[6]
        require(not pending)
        histogram[str(n)] += 1
    n = sum(previous.values())
    require(n == sum(int(k)*v for k,v in histogram.items()))
    for suffix in ('routine','other','same','transition','q0','q1'):
        require(checks[suffix] == counts['full/'+suffix]['base']['n'])
    for s in ('full', *map(str, range(32))):
        all_rows = counts[s+'/all']
        for arm, fields in all_rows.items():
            require(fields['n'] == n)
            for field in ('n','correct','excluded','ambiguous','silent'):
                require(fields[field] == sum(counts[s+'/'+p][arm][field]
                                             for p in ('fired','skipped')))
        require(all_rows['direct']['correct'] == checks['q1'])
        require(all_rows['wide']['excluded'] == n-checks['q1']-checks['q0'])
    return dict(pairs=previous, record_histogram=histogram, checks=checks)


def score(predictions, records, subset):
    # First request for R06 labels, after the complete forecast digest is locked.
    truth, check_subset = archive(True)
    require(subset == set(check_subset) and truth.keys() == records.keys())
    for j in truth:
        for x, y in zip(truth[j], records[j], strict=True):
            require([v[:2] for v in x] == y)
    counts = defaultdict(lambda: defaultdict(Counter))
    used = set()
    for j, side, shift, i, prior, answers in predictions:
        line = truth[j][side]
        require(i and line[i-1][1] == 409 and (j,side,shift,i) not in used)
        used.add((j,side,shift,i))
        key = 'full' if shift is None else str(shift)
        q, last = line[i][2], line[i-1][2]
        bit = 1 << q
        base = answers[0]
        hidden = shift is not None and (i-1+shift) % 32 < 4
        fired = prior != 1
        groups = [key+'/all', key+'/fired' if fired else key+'/skipped']
        if shift in (None, 13):
            groups.extend([key+('/routine' if not side else '/other'),
                           key+'/q'+str(q), key+('/transition' if last != q else '/same'),
                           key+('/hidden' if hidden else '/visible')])
            if j in subset:
                groups.append(key+'/slice364')
        # Deferring to base on silence is the same fallback for both
        # candidate masks. The two ingredients were sealed separately.
        safe = answers[2] if fired else base
        for arm, mask in zip((*ARMS, 'safe'), (*answers, safe), strict=True):
            hit = mask == bit
            bad = mask is not None and not mask & bit
            stats = dict(n=1, correct=int(hit), excluded=int(bad),
                         ambiguous=int(mask is not None and not hit and not bad),
                         silent=int(mask is None), gained=int(hit and base != bit),
                         lost=int(mask is not None and not hit and base == bit),
                         new_excl=int(bad and bool(base & bit)),
                         restored=int(mask is not None and not bad and not base & bit))
            for group in groups:
                counts[group][arm].update(stats)
    for by_arm in counts.values():
        ref = by_arm['base']
        for c in by_arm.values():
            require(c['n'] == ref['n'] == sum(c[x] for x in ('correct','excluded','ambiguous','silent')))
            if not c['silent']:
                require(c['correct'] == ref['correct'] + c['gained'] - c['lost'])
                require(c['excluded'] == ref['excluded'] + c['new_excl'] - c['restored'])
    return counts


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--forecast'], ['--write']))
    if os.name == 'nt':
        import ctypes
        require(ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1), 0x40))
    elif hasattr(os, 'nice'):
        os.nice(10)
    seal, predictions, records, subset = freeze()
    print(json.dumps(seal, sort_keys=True), flush=True)
    require(seal['forecasts'] == PIN)
    if sys.argv[1:] != ['--forecast']:
        summary = score(predictions, records, subset)
        fields = tuple(summary['full/all']['base'])
        compact = {k: {arm: [vals[f] for f in fields] for arm, vals in v.items()}
                   for k,v in summary.items()}
        doc = dict(seal=seal, fields=fields, counts=compact, crosscheck=crosscheck(summary))
        require(digest(predictions) == PIN)
        path = HERE/'transfer429.json'
        if sys.argv[1:] == ['--write']:
            with path.open('x', encoding='utf8', newline='\n') as f:
                json.dump(doc, f, sort_keys=True, separators=(',', ':'))
                f.write('\n')
        require(digest(json.loads(path.read_bytes())) == digest(doc))
        print('Verified', len(doc['counts']), 'groups')
