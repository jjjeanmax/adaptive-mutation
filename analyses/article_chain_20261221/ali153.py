"""Aggregate task-link ambiguity on the first Alibaba v2022 call-graph shard.

Only the original source archive and NumPy are required. No extraction to disk.
Names and identifiers are mapped to exact integer codes within each column.
No fields are reinterpreted as incident labels, phases or decision deadlines.
"""
from array import array
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tarfile

import numpy as np


DIGEST = 'df1fff9628d9e993440b2826912aa37e71d37cbddf9b9249389b2b71afbad2f9'
SIZE = 223061338
MEMBER = 1427792239
HEADER = b'timestamp,traceid,service,rpc_id,rpctype,um,uminstanceid,interface,dm,dminstanceid,rt'
FIELDS = 'timestamp traceid service rpc_id um uminstanceid interface dm dminstanceid rt'.split()
BASE = ('um', 'dm', 'interface')
INST = ('uminstanceid', 'dminstanceid')
SIGNATURES = {
    'instances': BASE + INST,
    'instances_service': BASE + INST + ('service',),
    'endpoints': BASE,
    'endpoints_service': BASE + ('service',),
}


def require(condition):
    if not condition:
        raise ValueError('inconsistent shard, schema or counts')


def lines(fp):
    rest = b''
    while chunk := fp.read(1 << 20):
        rows = (rest+chunk).split(b'\n')
        rest = rows.pop()
        require(len(rest) < (1 << 20))
        yield from rows
    if rest:
        yield rest


def parse(fp):
    counts = Counter()
    dictionaries = [{} for _ in FIELDS]
    data = array('I')
    it = lines(fp)
    require(next(it).rstrip(b'\r') == HEADER and data.itemsize == 4)
    for line in it:
        if line.count(b',') != 10 or b'"' in line:
            counts['bad_width_or_quote'] += 1
            counts['malformed_with_rpc_token'] += int(b',rpc,' in line)
            continue
        if b',rpc,' not in line:
            require(b',rpc,' not in line.lower())
            counts['other'] += 1
            continue
        fields = line.rstrip(b'\r').split(b',')
        if fields.pop(4) != b'rpc':
            counts['other'] += 1
            continue
        counts['rpc'] += 1
        require(fields[0].isdigit() and int(fields[0]) < 180000)
        data.append(int(fields[0]))
        for i in range(1,len(fields)):
            d = dictionaries[i]
            v = fields[i]
            code = d.get(v)
            if code is None:
                marker = v.strip().lower()
                absent = marker in (b'',b'unknown',b'none',b'null',b'nan',b'(?)',b'?',b'-1')
                if FIELDS[i] in INST and marker.startswith(b'unknown_pod_'):
                    absent = True
                code = d[v] = 0 if absent else len(d)+1
            data.append(code)
    counts['all_rows'] = counts['rpc'] + counts['other'] + counts['bad_width_or_quote']
    rows = np.frombuffer(data,dtype=np.uint32).reshape(-1,len(FIELDS))
    return dict(zip(FIELDS,rows.T,strict=True)),dict(counts)


def read(path):
    with path.open('rb') as raw:
        require(path.stat().st_size == SIZE and hashlib.file_digest(raw,'sha256').hexdigest() == DIGEST)
        raw.seek(0)
        with tarfile.open(fileobj=raw,mode='r|gz',bufsize=1 << 20) as tar:
            first = tar.next()
            require(first and first.isfile() and first.size == MEMBER and first.name.endswith('.csv'))
            with tar.extractfile(first) as f:
                columns,counts = parse(f)
            require(tar.next() is None)
    return columns,counts


def order(columns):
    return np.lexsort(tuple(reversed(columns)))


def starts(columns):
    n = len(columns[0])
    require(n>0 and all(len(c)==n for c in columns))
    change = np.zeros(n,dtype=bool)
    change[0] = True
    for c in columns:
        change[1:] |= c[1:] != c[:-1]
    return change


def calls(c):
    # Derive a unique dense number per exact (traceid,rpc_id) for de-duplication.
    require(c['traceid'].all() and c['rpc_id'].all())
    idx = order([c['traceid'],c['rpc_id']])
    offsets = starts([c['traceid'][idx],c['rpc_id'][idx]])
    number = np.empty(len(idx),np.uint32)
    number[idx] = offsets.cumsum(dtype=np.uint32)
    begin = np.flatnonzero(offsets)
    sizes = np.diff(np.append(begin,len(idx)))
    two = begin[sizes==2]
    first,second = idx[two],idx[two+1]
    mismatch,missing = {},{}
    any_missing = np.zeros(len(first),bool)
    any_mismatch = np.zeros(len(first),bool)
    for name in ('timestamp','rt')+SIGNATURES['instances_service']:
        left,right = c[name][first],c[name][second]
        absent = (left==0)|(right==0) if name!='timestamp' else np.zeros(len(first),bool)
        different = (left!=right)&~absent
        missing[name] = int(absent.sum())
        mismatch[name] = int(different.sum())
        if name in SIGNATURES['instances_service']:
            any_missing |= absent
            any_mismatch |= different
    result = dict(keys=len(begin),one=int((sizes==1).sum()),two=len(two),
                  more=int((sizes>2).sum()),max_copies=int(sizes.max()),
                  missing_in_pair=missing,disagree_if_both_present=mismatch,
                  link_missing=int(any_missing.sum()),
                  link_complete_disagrees=int((~any_missing&any_mismatch).sum()),
                  link_complete_agrees=int((~any_missing&~any_mismatch).sum()))
    return number,result


def distinct(v):
    return int(np.count_nonzero(np.bincount(v)))


def grouped(signature,window,trace,key):
    # Distinct traces within each group. A trace may occur in multiple groups.
    idx = order([signature,window,trace])
    begin = starts([signature[idx],window[idx]])
    sorted_trace = trace[idx]
    new_trace = begin.copy()
    new_trace[1:] |= sorted_trace[1:] != sorted_trace[:-1]
    at = np.flatnonzero(begin)
    traces = np.add.reduceat(new_trace,at,dtype=np.uint32)
    multi = traces>1
    repeated = np.repeat(multi,np.diff(np.append(at,len(trace))))
    ambiguous = idx[repeated]
    return dict(groups=len(at),multi_groups=int(multi.sum()),
                multi_rows=len(ambiguous),multi_calls=distinct(key[ambiguous]),
                multi_traces=distinct(trace[ambiguous]),max_traces=int(traces.max()),
                traces_in_groups=int(traces.sum()))


def analyze(columns):
    ids,coverage = calls(columns)
    missing = {name:int((c==0).sum()) for name,c in columns.items() if name!='timestamp'}
    valid = np.ones(len(ids),bool)
    for name in SIGNATURES['instances_service']:
        valid &= columns[name]!=0
    c = {name:v[valid] for name,v in columns.items() if name!='rt'}
    keys = ids[valid]
    results = {}
    for kind,names in SIGNATURES.items():
        fields = [c[k] for k in names]
        idx = order(fields)
        signature = np.empty(len(keys),np.uint32)
        signature[idx] = starts([v[idx] for v in fields]).cumsum(dtype=np.uint32)
        for width in [1,10,100,1000]:
            result = grouped(signature,c['timestamp']//width,c['traceid'],keys)
            if width>1:
                last = results[f'{kind}/{width//10}']
                require(last['groups']>=result['groups'] and last['multi_calls']<=result['multi_calls'])
            results[f'{kind}/{width}'] = result
    return dict(calls=coverage,absent=missing,trace_count=distinct(columns['traceid']),
                timestamp_range=[int(columns['timestamp'].min()),int(columns['timestamp'].max())],
                eligible=dict(rows=len(keys),calls=distinct(keys),traces=distinct(c['traceid'])),
                windows=results)


def main(args):
    require(len(args) in (1,2) and (len(args)==1 or args[1]=='--write'))
    columns,counts = read(Path(args[0]))
    out = dict(sha256=DIGEST,rows=counts,**analyze(columns))
    file = Path(__file__).with_suffix('.json')
    if len(args)==2:
        with file.open('x',encoding='utf-8',newline='\n') as target:
            json.dump(out,target,sort_keys=True,indent=2)
            target.write('\n')
    require(out==json.loads(file.read_text(encoding='utf-8')))
    print('ali153',hashlib.sha256(file.read_bytes().replace(b'\r\n',b'\n')).hexdigest())


if __name__=='__main__':
    main(sys.argv[1:])
