"""Audit only timestamp fields of three fixed public Precinct6 v2.1.0 live shards."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import sys
import time
from urllib.request import Request, urlopen

REVISION = 'ef20229d046b03c02061c396cd66b711745021ae'
BASE = 'https://huggingface.co/datasets/witfoo/precinct6-cybersecurity-100m'
INDEX = BASE.replace('/datasets/', '/api/datasets/') + '/tree/' + REVISION + '/signals'
PARTS = (0, 29, 57)
FIELDS = ['timestamp', 'event_time', 'timestamp_source', 'origin']
OUT = Path(__file__).with_name('counts.json')


def ensure(condition, reason):
    if not condition:
        raise ValueError(reason)


def get_bytes(url, start, end, size, etag):
    # Half-open ranges. Never fall back to downloading a full shard.
    headers = {'Range': f'bytes={start}-{end-1}', 'Accept-Encoding': 'identity'}
    for attempt in range(4):
        try:
            with urlopen(Request(url, headers=headers), timeout=40) as response:
                ensure(response.status == 206, 'missing partial response')
                ensure(response.headers.get('Content-Range') ==
                       f'bytes {start}-{end-1}/{size}', 'range mismatch')
                ensure(response.headers.get('ETag', '').strip('"') == etag, 'object moved')
                raw = response.read(end-start+1)
                ensure(len(raw) == end-start, 'wrong range length')
                return raw
        except (OSError, ValueError):
            if attempt == 3:
                raise RuntimeError('range read failed') from None
            time.sleep(attempt+1)


def time_ranges(metadata):
    # Inspect the footer first. A span over intervening fields is not allowed.
    ensure(metadata.schema.names[:4] == FIELDS, 'schema changed')
    ranges = []
    for group in range(metadata.num_row_groups):
        row = metadata.row_group(group)
        cols = [row.column(j) for j in range(4)]
        ensure([c.path_in_schema for c in cols] == FIELDS, 'nested names')
        ensure([c.physical_type for c in cols[:2]] == ['DOUBLE', 'DOUBLE'], 'time precision')
        spans = []
        for c in cols:
            start = c.dictionary_page_offset if c.has_dictionary_page else c.data_page_offset
            spans.append((start, start+c.total_compressed_size))
        ensure(all(a[1] == b[0] for a, b in zip(spans, spans[1:])), 'non-adjacent fields')
        ranges.append((spans[0][0], spans[-1][1]))
    return ranges


def measure(ingest, source):
    # The two clocks lack a documented synchronization bound. These count recorded offsets only.
    counts = Counter(rows=0, missing=0, paired=0, negative=0, zero=0,
                     positive=0,
                     integer_event_second=0, above_one_minute=0)
    for seen, reported in zip(ingest, source, strict=True):
        ensure(seen is not None and isfinite(seen), 'invalid intake')
        counts['rows'] += 1
        if reported is None or not isfinite(reported):
            counts['missing'] += 1
            continue
        d = seen-reported
        ensure(isfinite(d), 'invalid difference')
        counts['paired'] += 1
        counts['integer_event_second'] += int(reported) == reported
        counts['above_one_minute'] += d > 60
        if d < 0:
            counts['negative'] += 1
        elif d == 0:
            counts['zero'] += 1
        else:
            counts['positive'] += 1
    ensure(counts['rows'] == counts['missing'] + counts['paired'], 'lost rows')
    ensure(counts['paired'] == sum(counts[k] for k in (
        'negative', 'zero', 'positive')), 'lost pairs')
    return counts


def audit(item):
    import pyarrow as pa
    import pyarrow.parquet as pq

    size, etag = item['size'], item['xetHash']
    url = BASE + '/resolve/' + REVISION + '/' + item['path']
    def fetch(bounds):
        return get_bytes(url, *bounds, size, etag)
    tail = fetch((size-8, size))
    length = int.from_bytes(tail[:4], 'little')
    ensure(tail[4:] == b'PAR1' and 0 < length < 2000000, 'bad footer')
    offset = size-8-length
    footer = fetch((offset, size-8)) + tail
    meta = pq.read_metadata(pa.BufferReader(b'PAR1'+footer))
    spans = time_ranges(meta)
    sparse = bytearray(size)
    sparse[:4] = b'PAR1'
    sparse[offset:] = footer
    state = sha256(footer)
    with ThreadPoolExecutor(max_workers=5) as pool:
        for (start, end), raw in zip(spans, pool.map(fetch, spans), strict=True):
            ensure(4 <= start < end <= offset, 'bad data offset')
            sparse[start:end] = raw
            state.update(raw)
    result = Counter()
    reader = pq.ParquetFile(pa.BufferReader(sparse), read_dictionary=FIELDS[2:])
    for batch in reader.iter_batches(columns=FIELDS, use_threads=False):
        for i, value in ((2, 'artifact.timeuuid'), (3, 'live')):
            ensure(batch.column(i).unique().to_pylist() == [value], 'not a live intake')
        result.update(measure(batch.column(0).to_pylist(), batch.column(1).to_pylist()))
    ensure(result['rows'] == meta.num_rows, 'missing groups')
    return dict(counts=result, groups=meta.num_row_groups,
                published_file_sha256=item['lfs']['oid'], xet=etag,
                footer_then_columns_sha256=state.hexdigest())


def main():
    with urlopen(INDEX, timeout=30) as f:
        files = {v['path']: v for v in json.load(f) if v['path'].startswith('signals/signals-')}
    ensure(len(files) == 58, 'shard count')
    result = {}
    total = Counter()
    for part in PARTS:
        path = f'signals/signals-{part:05d}.parquet'
        item = audit(files[path])
        result[path] = item
        total.update(item['counts'])
        print(path, item['counts'], flush=True)
    return dict(repository=BASE, revision=REVISION, files=result, totals=total,
                elapsed_to_receiver_ms=None, threshold_pass_rate=None, phase_accuracy=None)


if __name__ == '__main__':
    ensure(sys.argv[1:] in ([], ['--write']), 'usage: measure.py [--write]')
    value = main()
    if sys.argv[1:]:
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(value, sort_keys=True, indent=2)+'\n')
    ensure(json.loads(OUT.read_bytes()) == value, 'aggregate mismatch')
    print(value['totals'])
