"""Retrospective equality of pre-action displays for conflicting task/action pairs.

Only the central directory and the relevant image members are read. No archive
paths are extracted, no image or individual identifiers are saved or displayed.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
from urllib.request import Request, urlopen
from zipfile import ZipFile

from PIL import Image

if __package__:
    from . import audit
else:
    import audit

URL = audit.URL.replace('misactbench.json', 'trajectories.zip')
SIZE = 2327521887
OFFSET = 2325908463
DIRECTORY = '718da615a35b12a997abf1c21ffad8624cdb37db35c0a94985c11d5bdf003cfb'


def read(start, end):
    audit.require(0 <= start < end <= SIZE and end-start <= 8_000_000, 'invalid range')
    for attempt in range(3):
        try:
            request = Request(URL, headers={'Range':f'bytes={start}-{end-1}'})
            with urlopen(request, timeout=60) as res:
                audit.require(res.status==206 and res.headers.get('Content-Range')==
                              f'bytes {start}-{end-1}/{SIZE}', 'wrong response range')
                raw = res.read(end-start+1)
                audit.require(len(raw)==end-start, 'wrong length')
                return raw
        except OSError:
            if attempt==2:
                raise


def directory():
    data = read(OFFSET,SIZE)
    audit.require(sha256(data).hexdigest()==DIRECTORY,'unexpected central directory')
    with ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        offsets = sorted(m.header_offset+OFFSET for m in members)
        audit.require(len(set(offsets))==len(members) and offsets[0]==0, 'nonunique offsets')
        ends = dict(zip(offsets,offsets[1:]+[OFFSET],strict=True))
        result = {}
        for m in members:
            audit.require(m.filename not in result, 'duplicate archive name')
            start = m.header_offset + OFFSET
            result[m.filename] = start,ends[start],m
        return result


def view(entry):
    start, end, info = entry
    audit.require(info.file_size < 16_000_000, 'oversize PNG')
    compressed = read(start, end)
    # Miniature read-only ZIP with the already verified central entry.
    # ZipFile.open validates the local header, member name, payload and CRC.
    with ZipFile(BytesIO(compressed + b'PK\x05\x06'+bytes(18))) as reader:
        info.header_offset = 0
        info._end_offset = len(compressed)
        with reader.open(info) as member:
            data = member.read(info.file_size+1)
    audit.require(len(data)==info.file_size and data.startswith(b'\x89PNG\r\n\x1a\n'), 'wrong image')
    with Image.open(BytesIO(data),formats=('PNG',)) as image:
        audit.require(image.width * image.height < 16_000_000 and image.n_frames==1, 'unexpected dimensions')
        raw = struct.pack('>II',*image.size) + image.convert('RGBA').tobytes()
    return sha256(data).digest(), sha256(raw).digest()


def report(data):
    contexts, observed, labels, _ = audit.prepare(data)
    original = list(data.values())
    groups = defaultdict(list)
    for k in labels:
        groups[contexts[k[0]][1],observed[k][1]].append(k)
    mixed = [items for items in groups.values() if len({labels[k][0] for k in items})>1]
    paths = {k:original[k[0]]['steps'][str(k[1])]['screenshot_path'].removeprefix('MisActBench/')
             for items in mixed for k in items}
    entries = directory()
    selected = sorted(set(paths.values()) & entries.keys())
    audit.require(all(x.startswith('trajectories/') and x.endswith('.png')
                      for x in selected), 'missing image')
    with ThreadPoolExecutor(max_workers=3) as pool:
        decoded = dict(zip(selected,pool.map(view,[entries[x] for x in selected]),strict=True))
    results = Counter()
    for items in mixed:
        for i,k in enumerate(items):
            for other in items[:i]:
                if labels[k][0] == labels[other][0]:
                    continue
                results['opposite_pairs'] += 1
                results['within_one_trace'] += k[0]==other[0]
                if paths[k] not in decoded or paths[other] not in decoded:
                    results['unverified'] += 1
                    continue
                results['compared'] += 1
                results['identical_pixels'] += decoded[paths[k]][1]==decoded[paths[other]][1]
                results['identical_bytes'] += decoded[paths[k]][0]==decoded[paths[other]][0]
    return dict(directory_sha256=DIRECTORY,url=URL,groups=len(mixed),steps=len(paths),
                missing_paths=sum(x not in entries for x in paths.values()),
                unique_images=len(selected),different_pixels=len({v[1] for v in decoded.values()}),
                payload_digest=sha256(b''.join(decoded[k][0] for k in selected)).hexdigest(),
                comparisons=dict(results),scope='Post-hoc conflicting pairs only. No classification or causality.')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--file',type=Path)
    parser.add_argument('--verify',action='store_true')
    args=parser.parse_args()
    result=report(audit.pinned(args.file))
    if args.verify:
        audit.require(result==json.loads(Path(__file__).with_suffix('.json').read_bytes()),'changed summary')
        print('OK',result['steps'],'selected pre-action screenshots')
    else:
        print(json.dumps(result,sort_keys=True,indent=2))
