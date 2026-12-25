"""Aggregate comparisons on a pinned inert byte stream, never unpickle data."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from pickletools import genops
from struct import unpack_from
import sys
from urllib.request import urlopen

REVISION = '76bf718418e80549c49ac615857f8edda352ec99'
SOURCE = 'https://raw.githubusercontent.com/pboulieris/FraudNLP/' + REVISION + '/'
CACHE = Path(__file__).resolve().parents[2] / '.venv' / 'fraud166'
NAME = 'Fraud Detection with Natural Language Processing'
PINS = {
    NAME+'.rar': (20829776, 'b160f433d4384c7cdd821fb63d03b17ceeb9bd1a58a371aae44a1a7bffafced5'),
    'vocab.csv': (57245, 'e25161ab2f1626aaab8fbc0ae3f25d1a0603e32a7b759fc0406bb50783f70ba0'),
    NAME+'.pkl': (101085533, 'bce10b36225447861e5e85a679f01e5d5319320b4a3d7c91066e63b2f47cf5cd'),
}
N = 105303
COLUMNS = ['actions', 'times', 'execution_time', 'Amount', 'device_freq',
           'ip_freq', 'beneficiary_freq', 'application_freq', 'is_fraud']


def check(ok):
    if not ok:
        raise ValueError('unexpected archive or record layout')


def verify(name, data):
    size, digest = PINS[name]
    check(len(data) == size and sha256(data).hexdigest() == digest)


def local(name, fetch):
    path = CACHE / name
    if fetch and not path.exists():
        with urlopen(SOURCE + name.replace(' ', '%20'), timeout=180) as response:
            data = response.read(PINS[name][0]+1)
        verify(name, data)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
    verify(name, path.read_bytes())
    return path


def data_source(fetch):
    vocab = local('vocab.csv', fetch)
    words = list(csv.reader(StringIO(vocab.read_text(encoding='utf8'))))
    check(words[0] == ['Name'] and len(words) == 1917 and all(len(w)==1 for w in words))
    path = local(NAME+'.rar', fetch)
    # The RAR reader is an optional dependency only for archive processing.
    sys.path.insert(0, str(CACHE / 'deps'))
    from unrar.cffi import rarfile
    archive = rarfile.RarFile(str(path), pwd='FraudNLP')  # public README convention
    check(archive.namelist()==[NAME+'.pkl'])
    item = archive.getinfo(NAME+'.pkl')
    check(item.file_size==PINS[item.filename][0])
    return archive.read(item.filename), len(words)-1


def columns(data):
    """Only the fixed file is accepted. No globals, reducers or objects are invoked."""
    verify(NAME+'.pkl', data)
    memo, strings, names, labels = [], [], [], ()
    previous = None
    # Fields 0 and 1 are two consecutive C-order vectors of JSON strings.
    # int64 fields occupy columns 2 and 8 (slice(2, 14, 6)).
    for opcode, value, offset in genops(data):
        kind = opcode.name
        if offset == 3791325:
            check(kind=='BYTEARRAY8' and len(value)==N*16)
            labels = unpack_from('<105303q', value, N*8)
        if 5476383 < offset <= 100242624:
            if kind in ('BINUNICODE','SHORT_BINUNICODE'):
                strings.append(value)
            elif kind in ('BINGET','LONG_BINGET'):
                check(0 <= value < len(memo) and isinstance(memo[value],str))
                strings.append(memo[value])
            else:
                check(kind in ('MEMOIZE','FRAME','MARK','APPENDS'))
        if 100242779 <= offset <= 100242885 and kind=='SHORT_BINUNICODE':
            names.append(value)
        if kind == 'MEMOIZE':
            memo.append(previous if type(previous) is str else None)
        previous = value
    check(names==COLUMNS and len(strings)==2*N)
    check(Counter(labels)==Counter({0:105202,1:101}))
    return zip(strings[:N], strings[N:], labels, strict=True)


def decode(actions, times, size):
    codes = json.loads(actions)
    check(type(codes) is list and codes and all(
        type(row) is list and (not row or (len(row)==1 and
        type(row[0]) is int and 0 <= row[0] < size)) for row in codes))
    ids = tuple(row[0] if row else None for row in codes)
    if not times.endswith(']'):
        return ids, None
    gaps = json.loads(times)
    check(type(gaps) is list and len(gaps)==len(ids) and gaps[0]==0 and all(
        type(t) in (float,int) and 0<=t<2**53 and t==int(t) for t in gaps))
    return ids, tuple(map(int,gaps))


def keys(ids, gaps):
    """Indices strictly before the final slot. No amount, outcome or final gap."""
    prefix = ids[:-1]
    hist = gaps[:-1]
    for width in 1, 3, 5, 10:
        if len(prefix)>=width:
            yield 'last_'+str(width), prefix[-width:]
    yield 'whole', prefix
    yield 'whole_with_gaps', (prefix, hist)
    if len(prefix)>=3:
        yield 'last_3_with_internal_gaps', (prefix[-3:],hist[-2:])
    # Fixed observation depth avoids knowing which call will be the last one.
    for width in 1, 3, 5, 10:
        if len(prefix)>=width:
            yield 'first_'+str(width), prefix[:width]
            if width>1:
                yield f'first_{width}_timed', (prefix[:width], hist[:width])

def group_metrics(confirmed, other, total):
    common = set(confirmed) & set(other)
    return dict(confirmed=confirmed.total(), other=total, shared_keys=len(common),
                confirmed_in_shared=sum(confirmed[k] for k in common),
                other_in_shared=sum(other[k] for k in common),
                disjoint_row_pairs=sum(min(confirmed[k],other[k]) for k in common))


def audit(rows, size):
    counts, common, support, totals = Counter(), {}, {}, Counter()
    # Restrict memory by counting only control keys shared with at least one
    # positive. No prediction, learning, or performance estimate here.
    for actions, times, label in sorted(rows, key=lambda x:x[2], reverse=True):
        check(label in (0,1))
        codes, gaps = decode(actions, times, size)
        counts['rows'] += 1
        counts['confirmed'] += label
        counts['action_slots'] += len(codes)
        counts['empty_slots'] += codes.count(None)
        if gaps is None:
            check(label==0)
            counts['truncated_times'] += 1
            continue
        counts['time_slots'] += len(gaps)
        if None in codes:
            counts['with_empty'] += 1
            counts['confirmed_with_empty'] += label
            continue
        if len(codes)<2:
            counts['no_prefix'] += 1
            counts['confirmed_no_prefix'] += label
            continue
        counts['usable'] += 1
        counts['usable_confirmed'] += label
        counts['prior_tie'] += int(0 in gaps[1:-1])
        counts['final_tie'] += int(gaps[-1]==0)
        counts['final_over_250ms'] += int(gaps[-1]>250)
        counts['confirmed_final_over_250ms'] += int(label and gaps[-1]>250)
        for key, feature in keys(codes, gaps):
            if label:
                common.setdefault(key,Counter())[feature] += 1
            else:
                totals[key] += 1
                if key in common and feature in common[key]:
                    support.setdefault(key,Counter())[feature] += 1
    return dict(counts=dict(counts), groups={
        name: group_metrics(common.get(name, Counter()),support.get(name, Counter()),totals[name])
        for name in set(totals) | set(common)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true', help='fetch pinned data into ignored cache')
    source, size = data_source(parser.parse_args().fetch)
    report = audit(columns(source), size)
    check(report['counts']['rows']==N and report['counts']['truncated_times']==1)
    report.update(revision=REVISION, files=PINS)
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
