"""Local aggregate audit of frozen predictions and independent receipts.

Usage: python -B review149.py JOB.json JOB_SHA256 MASKS.jsonl RECEIPTS.jsonl REGISTRY.jsonl INTERVALS.jsonl

The independent reviewer pins the exact bytes of JOB beforehand. Its only keys
are uncertainty_ns and the lowercase SHA-256 digests masks, receipts, registry,
intervals. A matching digest does not establish provenance or the completeness
of the register. A zero exit status means that the calculation ran.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys
import unicodedata

import intervals149


FILES = ('masks', 'receipts', 'registry', 'intervals')
MASK = intervals149.COMMON | {'bound', 'mask'}


def _reject(*_):
    raise ValueError('invalid review input')


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        _reject()
    return obj


def _parse(raw):
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
                     parse_constant=_reject, parse_float=_reject)
    if type(obj) is not dict:
        _reject()
    return obj


def _pinned(path, digest):
    data = Path(path).read_bytes()
    if sha256(data).hexdigest() != digest:
        _reject()
    return data


def _rows(raw):
    # One object per line. A zero-byte file represents no observations.
    if not raw:
        return []
    if b'\r' in raw.replace(b'\r\n', b'\n'):
        _reject()
    rows = []
    for line in raw.removesuffix(b'\n').split(b'\n'):
        row = _parse(line)
        for key in ('session', 'task', 'request'):
            if key in row:
                name = row[key]
                if (type(name) is not str or not name or name.strip() != name or
                        any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in name)):
                    _reject()
        rows.append(row)
    return rows


def _join(masks, receipts):
    # No receipt is ever allowed to create or modify a prediction.
    answers = {}
    for mask in masks:
        if mask.keys() != MASK or mask['request'] in answers:
            _reject()
        answers[mask['request']] = dict(mask, arrival=None)
    for receipt in receipts:
        if receipt.keys() != MASK | {'arrival'} or type(receipt['arrival']) is not int:
            _reject()
        answer = answers.get(receipt['request'])
        if answer is None or answer['arrival'] is not None:
            _reject()
        if any(type(receipt[k]) is not type(answer[k]) or receipt[k] != answer[k]
               for k in MASK):
            _reject()
        answer['arrival'] = receipt['arrival']
    return list(answers.values())


def review(job_path, job_sha256, masks_path, receipts_path, registry_path, intervals_path):
    """Report only aggregates. Count absent times even on unresolved requests."""
    job = _parse(_pinned(job_path, job_sha256))
    if (job.keys() != set(FILES) | {'uncertainty_ns'} or
            type(job['uncertainty_ns']) is not int or job['uncertainty_ns'] < 0):
        _reject()
    paths = (masks_path, receipts_path, registry_path, intervals_path)
    masks, receipts, registry, intervals = (
        _rows(_pinned(path, job[name])) for name, path in zip(FILES, paths, strict=True))
    answers = _join(masks, receipts)
    result = intervals149.score(answers, registry, intervals,
                                uncertainty_ns=job['uncertainty_ns'])
    counts = dict(masks=len(masks), receipts=len(receipts),
                  masks_without_receipt=len(masks) - len(receipts),
                  requests_without_finish=sum(r['finish'] is None for r in registry),
                  intervals_without_phase=sum(i['phase'] is None for i in intervals))
    cells = result['phases'].values()
    complete = (all(c['n'] for c in cells) and not result['unknown']
                and not result['unverified'] and not counts['masks_without_receipt']
                and not counts['requests_without_finish'] and not counts['intervals_without_phase'])
    # An 80% timing rate can otherwise hide missing receipts. Never export a
    # positive phase verdict from an incomplete batch or claim field validation.
    thresholds = result.pop('all_met')
    for cell in cells:
        cell.pop('both')
    return dict(result, **counts, numeric_thresholds_met=thresholds if complete else None,
                provenance_verified=False)


def main(argv):
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        output = json.dumps(review(*argv), sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, OSError, RecursionError, OverflowError):
        # Bad UTF-8, numeric literals, JSON errors and file paths may contain
        # private text. Never include a parser message or traceback.
        print('Invalid review inputs.', file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
