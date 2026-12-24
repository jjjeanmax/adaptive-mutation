"""Read bounded, public Zenodo prefixes, never extracting archive paths."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import tarfile
from urllib.request import Request, urlopen

SOURCES = {'trace1_aa': ('24065178', 2 << 20), 'trace2_aa': ('24065177', 8 << 20)}


def download(name, dest):
    record, size = SOURCES[name]
    url = f'https://zenodo.org/records/{record}/files/{name}?download=1'
    data = bytearray()
    while len(data) < size:
        offset = len(data)
        stop = size - 1
        req = Request(url, headers={'Range': f'bytes={offset}-{stop}'})
        with urlopen(req, timeout=70) as rsp:
            piece = rsp.read(size - offset + 1)
            prefix = f'bytes {offset}-{offset+len(piece)-1}/'
            if (not piece or rsp.status != 206 or not rsp.headers.get('Content-Range','').startswith(prefix)
                    or len(piece) > size-offset):
                raise ValueError('invalid range reply')
            data.extend(piece)
    with (dest/name).open('xb') as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    item = dict(pairs)
    if len(pairs) != len(item):
        raise ValueError('duplicate key')
    return item


def documents(data):
    import zstandard
    # The source is intentionally cut mid-archive. Only complete regular files
    # are eligible. No path, owner, permissions or code is imported.
    with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as stream:
        with tarfile.open(fileobj=stream, mode='r|') as archive:
            try:
                for entry in archive:
                    if not entry.isfile():
                        continue
                    if not 0 < entry.size <= 64 << 20 or entry.offset_data > 512 << 20:
                        raise ValueError('unexpected member size')
                    payload = archive.extractfile(entry).read()
                    if len(payload) != entry.size:
                        raise ValueError('short read')
                    obj = json.loads(payload, object_pairs_hook=unique)
                    if len(obj['data']) != 1:
                        raise ValueError('unexpected grouping')
                    yield obj['data'][0]
            except tarfile.ReadError as e:
                if str(e) != 'unexpected end of data':
                    raise


def cohort(path):
    data = path.read_bytes()
    if len(data) != SOURCES[path.name][1]:
        raise ValueError('unexpected prefix size')
    seen = Counter()
    for trace in documents(data):
        seen[trace['traceID']] += 1
    if not seen:
        raise ValueError('no traces')
    return data, seen, hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    import sys
    print(download(sys.argv[1], Path(sys.argv[2])))
