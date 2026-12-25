"""TalTech NAD-CD. Descriptive paired counts, no task or incident inference."""
import argparse
import bz2
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen

REVISION = 'a2b83daf10b463d13d3ccc7cb095ef250a1ff122'
URL = f'https://media.githubusercontent.com/media/ristov/nad-cd/{REVISION}/nad-cd.csv.bz2'
SIZE = 64 * 1024**2
SHA = 'a9a31ef4169411429622a390d4492f7962a05498bc445311dc31229b9a4a7727'
HEADER = 'd57f4c5c58b7d3b0b948ef4aa3102d0103f77929da7c19278db15379df3d253a'
MONTHS = ('2022-10', '2022-11')


def require(ok):
    if not ok:
        raise ValueError('unexpected NAD-CD layout or time boundary')


def prefix(path):
    if path:
        with path.open('rb') as f:
            data = f.read(SIZE)
    else:
        req = Request(URL, headers={'Range': f'bytes=0-{SIZE-1}'})
        with urlopen(req, timeout=180) as res:
            require(res.status == 206 and res.headers.get('Content-Range') ==
                    f'bytes 0-{SIZE-1}/533393496')
            data = res.read(SIZE + 1)
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA)
    return data


def rows(data):
    # A compressed prefix does not include the stream trailer. Stop on the
    # first December record. Reaching EOF early is a failed check.
    decoder = bz2.BZ2Decompressor()
    tail = b''
    def lines():
        nonlocal tail
        for i in range(0, len(data), 2**20):
            chunk = tail + decoder.decompress(data[i:i+2**20])
            seq = chunk.split(b'\n')
            tail = seq.pop()
            for line in seq:
                yield line.decode('utf-8') + '\n'
    records = csv.reader(lines(), strict=True)
    head = next(records)
    require(hashlib.sha256(','.join(head).encode()).hexdigest() == HEADER)
    yield from records


def pair_summary(table):
    shared = [p for p in table.values() if min(p) > 0]
    return dict(keys=len(table), mixed_keys=len(shared),
                important_with_other=sum(p[1] for p in shared),
                irrelevant_with_other=sum(p[0] for p in shared),
                disjoint_pairs=sum(min(p) for p in shared))


def audit(records):
    totals = {m: Counter() for m in MONTHS}
    cells = {m: {} for m in MONTHS}
    precise = {m: {} for m in MONTHS}
    plain = {m: {} for m in MONTHS}
    sig = {m: {} for m in MONTHS}
    last = -1
    for v in records:
        require(len(v) == 48)
        epoch, day = int(v[0]), v[1][:10]
        require(epoch >= last)
        last = epoch
        if day == '2022-12-01':
            break
        month = day[:7]
        require(month in MONTHS and v[12] in ('0', '1'))
        alerts, y = int(v[5]), int(v[12])
        require(alerts > 0)
        c = totals[month]
        c['groups'] += 1
        c['alerts'] += alerts
        c['important'] += y
        c['multiple_alerts'] += int(alerts > 1)
        c['multiple_hosts'] += int(v[9] == '-1')
        c['important_multiple_hosts'] += y * int(v[9] == '-1')
        c['multiple_internal_ports'] += int(v[10] == '-1')
        features = (v[3], v[6], v[10], alerts)
        plain[month].setdefault(features[1:], [0, 0])[y] += 1
        sig[month].setdefault(features[0], [0, 0])[y] += 1
        cells[month].setdefault(features, [0, 0])[y] += 1
        if v[9] != '-1' and v[10] != '-1':
            c['one_host_port'] += 1
            c['important_one_host_port'] += y
            precise[month].setdefault((v[9], *features), [0, 0])[y] += 1
    else:
        raise ValueError('December boundary missing')
    result = {}
    for month in MONTHS:
        require(totals[month]['groups'] > 0)
        result[month] = dict(totals=dict(totals[month]),
                             without_signature=pair_summary(plain[month]),
                             signature_only=pair_summary(sig[month]),
                             with_signature=pair_summary(cells[month]),
                             one_host_port=pair_summary(precise[month]))
    transfer = Counter()
    for signature, counts in sig[MONTHS[1]].items():
        prior = sig[MONTHS[0]].get(signature)
        if not prior or min(prior) > 0:
            transfer['unseen_or_mixed'] += sum(counts)
            transfer['important_unseen_or_mixed'] += counts[1]
        else:
            label = int(prior[1] > 0)
            transfer['same'] += counts[label]
            transfer['opposite'] += counts[1-label]
            transfer['important_correct'] += counts[1] * label
    return dict(revision=REVISION, prefix_bytes=SIZE, sha256=SHA, months=result,
                signature_oct_to_nov=dict(transfer))


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--local', type=Path)
    args.add_argument('--write', action='store_true')
    ns = args.parse_args()
    summary = audit(rows(prefix(ns.local)))
    report = Path(__file__).with_suffix('.json')
    if ns.write:
        with report.open('x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    require(json.loads(report.read_text(encoding='utf-8')) == summary)
    print(json.dumps(summary, indent=2))
