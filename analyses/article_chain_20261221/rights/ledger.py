"""Aggregate only. No raw records, pseudonyms or timelines leave memory."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import csv
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import tarfile
import zipfile


SHA256 = 'd493e3378508b7f3141253c421c2267923fd8ca60ea4088afe72b21b8228d224'
CSV = 'amzn-anon-access-samples-history-2.0.csv'
SIZE = 44_583_050
HEADER = ['ACTION', 'TARGET_NAME', 'LOGIN', 'REQUEST_DATE', 'AUTHORIZATION_DATE']
ACTIONS = {'add_access': 1, 'remove_access': 2}
DELAYS = (1, 60, 3600, 86400)
EXPECTED = Path(__file__).with_name('ledger_expected.json')


def history(path):
    archive = Path(path).read_bytes()
    if hashlib.sha256(archive).hexdigest() != SHA256:
        raise ValueError('unexpected UCI archive digest')
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        data = z.read('amzn-anon-access-samples.tgz')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r|gz', bufsize=8192) as tar:
        for member in tar:
            if member.name == CSV:
                if not member.isfile() or member.size != SIZE:
                    raise ValueError('invalid history member')
                raw = tar.extractfile(member).read()
                if len(raw) != SIZE:
                    raise ValueError('truncated history')
                return raw
            # Stream past the 4.8 GB sparse table in bounded blocks. Small
            # forward seeks in tarfile repeatedly copy the decompressed buffer.
            while tar.fileobj.tell() < tar.offset:
                if not tar.fileobj.read(min(8 << 20, tar.offset - tar.fileobj.tell())):
                    raise ValueError('truncated stream')
    raise ValueError('missing history member')


def second(text):
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is not None or dt.isoformat(sep=' ', timespec='seconds') != text:
        return None
    return dt.toordinal() * 86400 + dt.hour * 3600 + dt.minute * 60 + dt.second


def comparisons():
    return dict(pairs=0, boundaries=0, pairs_with_change=0, pairs_with_revocation=0,
                pairs_with_grant=0, missed_revocations=0, missed_grants=0, same=0,
                delays_seconds={str(d): dict(stale_grant=0, stale_revocation=0,
                                             same=0, unknown=0) for d in DELAYS})


def compare(result, stamps, states, indices):
    if not indices:
        return
    result['pairs'] += 1
    result['boundaries'] += len(indices)
    changes = {states[i] for i in indices if states[i] != states[i-1]}
    result['pairs_with_change'] += bool(changes)
    result['pairs_with_revocation'] += 2 in changes
    result['pairs_with_grant'] += 1 in changes
    for i in indices:
        current = states[i]
        if states[i-1] == current:
            result['same'] += 1
        else:
            result['missed_revocations' if current == 2 else 'missed_grants'] += 1
        for delay in DELAYS:
            pos = bisect_right(stamps, stamps[i] - delay, 0, i) - 1
            if pos < 0 or states[pos] == 3:
                label = 'unknown'
            elif states[pos] == current:
                label = 'same'
            else:
                label = 'stale_grant' if current == 2 else 'stale_revocation'
            result['delays_seconds'][str(delay)][label] += 1


def summarize(rows):
    if next(rows, None) != HEADER:
        raise ValueError('invalid history columns')
    totals = dict(rows=0, add_access=0, remove_access=0, missing_key=0, invalid_request=0,
                  invalid_authorization=0, request_after_authorization=0, excluded_rows=0,
                  pairs=0, single_block_pairs=0, blocks=0, ambiguous_blocks=0,
                  rows_in_ambiguous_blocks=0, extra_rows_in_unanimous_blocks=0,
                  boundaries_touching_ambiguity=0, clean_pairs=0)
    events = defaultdict(list)
    bad_dates = set()
    for row in rows:
        if len(row) != 5 or row[0] not in ACTIONS:
            raise ValueError('unexpected history record')
        action, target, login, request, authorization = row
        totals['rows'] += 1
        totals[action] += 1
        req, stamp = second(request), second(authorization)
        reversed_order = req is not None and stamp is not None and req > stamp
        totals['invalid_request'] += req is None
        totals['invalid_authorization'] += stamp is None
        totals['request_after_authorization'] += reversed_order
        missing_key = not login.strip() or not target.strip()
        totals['missing_key'] += missing_key
        if not missing_key and (req is None or stamp is None or reversed_order):
            bad_dates.add((login, target))
        if missing_key or stamp is None:
            totals['excluded_rows'] += 1
            continue
        events[login, target].append((stamp, ACTIONS[action]))

    full, clean = comparisons(), comparisons()
    totals['pairs'] = len(events)
    for pair, series in events.items():
        # A mask of 3 denotes both actions in one second, in unknown order.
        masks = {}
        for stamp, value in series:
            masks[stamp] = masks.get(stamp, 0) | value
        stamps = sorted(masks)
        states = [masks[t] for t in stamps]
        ambiguous = states.count(3)
        uncertain_rows = sum(masks[t] == 3 for t, _ in series)
        totals['single_block_pairs'] += len(stamps) == 1
        totals['blocks'] += len(stamps)
        totals['ambiguous_blocks'] += ambiguous
        totals['rows_in_ambiguous_blocks'] += uncertain_rows
        totals['extra_rows_in_unanimous_blocks'] += len(series) - uncertain_rows - (len(stamps) - ambiguous)
        indices = [i for i in range(1, len(stamps)) if 3 not in (states[i-1], states[i])]
        totals['boundaries_touching_ambiguity'] += len(stamps) - 1 - len(indices)
        compare(full, stamps, states, indices)
        if not ambiguous and pair not in bad_dates:
            totals['clean_pairs'] += 1
            compare(clean, stamps, states, indices)
    return dict(quality=totals, eligible=full, clean=clean)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--check', action='store_true', help='verify the stored aggregate counts')
    args = parser.parse_args()
    raw = history(args.archive)
    with io.TextIOWrapper(io.BytesIO(raw), encoding='utf-8-sig', newline='') as source:
        report = summarize(csv.reader(source, strict=True))
    report.update(archive_sha256=SHA256, history_sha256=hashlib.sha256(raw).hexdigest(),
                  history_bytes=SIZE, source_doi='10.24432/C5JW2K')
    if args.check:
        if json.loads(EXPECTED.read_text(encoding='utf-8')) != report:
            raise SystemExit('aggregate counts differ')
        print('All ledger counts match.')
    else:
        print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
