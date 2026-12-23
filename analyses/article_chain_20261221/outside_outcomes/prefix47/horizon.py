"""Additional retrospective audit for complete IDEA rows, isolated from the phase labels."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import lzma
from pathlib import Path

import warden

OFFSETS_MS = (0, 250, 1000, 5000, 30_000, 60_000)
HERE = Path(__file__).resolve().parent
BASE = datetime(1970, 1, 1, tzinfo=timezone.utc)
FIELDS = ('EventTime', 'DetectTime', 'CreateTime', 'CeaseTime')


def usec(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError('missing UTC offset')
    d = dt - BASE
    return (86400 * d.days + d.seconds) * 1_000_000 + d.microseconds


def observe(rows):
    # Split equality out: an instant at end is outside [start, end).
    cells = {str(ms): dict(open=0, backdated=0, seen=0, formed=0) for ms in OFFSETS_MS}
    result = dict(total=0, missing=0, inverted=0, complete_ordered=0,
                  positive_duration=0, detected_before_end=0,
                  created_before_end=0, created_at_end=0, offsets_ms=cells)
    for row in rows:
        result['total'] += 1
        if not all(key in row for key in FIELDS):
            result['missing'] += 1
            continue
        start, seen, formed, end = (usec(row[key]) for key in FIELDS)
        if end < start or not start <= seen <= formed:
            result['inverted'] += 1
            continue
        result['complete_ordered'] += 1
        result['positive_duration'] += int(start < end)
        result['detected_before_end'] += int(seen < end)
        result['created_before_end'] += int(formed < end)
        result['created_at_end'] += int(formed == end)
        for ms in OFFSETS_MS:
            t = start + ms * 1000
            if t < end:
                c = cells[str(ms)]
                c['open'] += 1
                c['backdated'] += int(start < t)
                c['seen'] += int(seen < t)
                c['formed'] += int(formed < t)
    return result


def verify(result, reference):
    need = warden.check
    need(result['total'] == reference['records'])
    n = result['complete_ordered']
    need(n + result['inverted'] == reference['coverage']['1111'])
    need(result['missing'] + n + result['inverted'] == result['total'])
    need(all(type(v) is int and v >= 0 for k,v in result.items() if k != 'offsets_ms'))
    need(result['created_before_end'] <= result['detected_before_end'] <=
         result['positive_duration'] <= n)
    need(result['created_at_end'] + result['created_before_end'] <= n)
    need(set(result['offsets_ms']) == {str(ms) for ms in OFFSETS_MS})
    last = result['positive_duration']
    for ms in OFFSETS_MS:
        c = result['offsets_ms'][str(ms)]
        need(set(c) == {'open','backdated','seen','formed'})
        need(all(type(v) is int and v >= 0 for v in c.values()))
        need(c['formed'] <= c['seen'] <= c['backdated'] <= c['open'] <= last)
        need(c['backdated'] == (c['open'] if ms else 0))
        need(c['formed'] <= result['created_before_end'] and
             c['seen'] <= result['detected_before_end'])
        if not ms:
            need(c['open'] == last)
        last = c['open']


def replay(path):
    h = sha256()
    def stream():
        with lzma.open(path, 'rb') as raw:
            for line in raw:
                h.update(line)
                yield json.loads(line)
    result = observe(stream())
    warden.check(h.hexdigest() == warden.JSONL)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--xz', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    file = HERE / 'horizon.json'
    reference = json.loads((HERE / 'warden.json').read_bytes())
    warden.validate(reference)
    if args.xz:
        observed = replay(args.xz)
        verify(observed, reference)
        if args.record:
            with file.open('x', encoding='utf-8') as out:
                json.dump(observed, out, sort_keys=True, indent=2)
                out.write('\n')
        warden.check(observed == json.loads(file.read_bytes()))
    elif args.record:
        parser.error('record requires source')
    result = json.loads(file.read_bytes())
    verify(result, reference)
    print(result)
