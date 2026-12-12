"""Passive timing audit of the first documented step of the smallest full CAM-LDS scenario ZIP."""
import csv
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
import struct
from urllib.request import Request, urlopen
import zipfile
import zlib

from .audit import CAM_COMMIT, check, fetch_pinned


ZIP = 'https://zenodo.org/records/18861762/files/scenario_7.zip'
SIZE = 160106901
DIRECTORY = '0aa5db56012618b7cd4536aaccf9d0d5597a2e0327c04816c65ac9b103180f46'
TABLE = 'e300f508c5611e11a835d2dea575b152e85c9eed08ac3e945ec7f42cc0433d81'


def part(start, end):
    check(0 <= start <= end < SIZE and end-start < 2_000_000, 'unexpected byte range')
    url = f'{ZIP}?download=1&range={start}-{end}'
    request = Request(url, headers={'Range': f'bytes={start}-{end}'})
    with urlopen(request, timeout=30) as response:
        check(response.status == 206 and response.headers.get('Content-Range') ==
              f'bytes {start}-{end}/{SIZE}', 'required ZIP range missing')
        data = response.read(end-start+2)
    check(len(data) == end-start+1, 'truncated range')
    return data


def entries():
    tail = part(SIZE-65536, SIZE-1)
    end = tail.rfind(zipfile.stringEndArchive)
    check(end >= 0, 'ZIP directory missing')
    magic, disk, directory_disk, count, total, size, offset, _ = struct.unpack_from('<4s4H2LH', tail, end)
    check(disk == directory_disk == 0 and count == total and
          offset + size == SIZE-65536+end, 'unsupported ZIP directory')
    directory = part(offset, offset+size-1)
    check(sha256(directory).hexdigest() == DIRECTORY, 'unexpected central directory')
    with zipfile.ZipFile(BytesIO(directory + struct.pack('<4s4H2LH', magic, 0, 0, total, total, size, 0, 0))) as z:
        return {entry.filename: entry for entry in z.infolist()}


def member(info):
    check(info.compress_type == zipfile.ZIP_DEFLATED and
          0 < info.compress_size < info.file_size < 15_000_000, 'unexpected member')
    header = part(info.header_offset, info.header_offset+29)
    check(header.startswith(zipfile.stringFileHeader), 'member header missing')
    name_size, extra_size = struct.unpack_from('<HH', header, 26)
    start = info.header_offset+30+name_size+extra_size
    compressed = part(start, start+info.compress_size-1)
    inflater = zlib.decompressobj(-15)
    data = inflater.decompress(compressed, info.file_size+1)
    check(inflater.eof and len(data) == info.file_size and not inflater.unused_data and
          zlib.crc32(data) == info.CRC, 'member checksum differs')
    return data


def audit():
    url = f'https://raw.githubusercontent.com/ait-aecid/attack-manifestations-interpretation/{CAM_COMMIT}/attack_times.csv'
    intervals = csv.DictReader(StringIO(fetch_pinned(url, 110000, TABLE).decode()), delimiter=';')
    (selected,) = [row for row in intervals if row['scenario'] == '7' and row['event_id'] == '1']
    left, right = float(selected['start']), float(selected['end'])
    files = entries()
    paths = ['scenario_7/attacker/logs/attackmate.json', 'scenario_7/attacker/logs/output.log',
             min(path for path in files if path.endswith('/logs/log/suricata/eve.json'))]
    source, output, sensor = [member(files[path]) for path in paths]
    # The authors expand extraction windows by -2/+4 s. Check the original clocks directly.
    commands = (json.loads(row) for row in source.splitlines())
    matched = [op for op in commands if 'start-datetime' in op and
               datetime.fromisoformat(op['start-datetime']).replace(tzinfo=timezone.utc).timestamp() == left + 2]
    check(len(matched) == 1, 'no unique start witness')
    operation = matched[0]
    # Compare opaque equality within the publisher's logs. Never output identifiers or payloads.
    opaque_op = operation['cmd'].split('\n', 1)[0].encode()
    end_blocks = []
    for block in re.split(rb'(?m)(?=^--- \d{4}-)', output):
        header = re.match(rb'^--- (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)', block)
        key = re.search(rb'---\r?\n\r?\nCommand: ([^\r\n]*)', block)
        if header and key and key[1] == opaque_op:
            stamp = datetime.strptime(header[1].decode(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
            if stamp.timestamp() >= left + 2 - 1:
                end_blocks.append(stamp.timestamp())
    check(end_blocks and min(end_blocks) == right-4, 'completion marker does not reproduce the end window')
    totals = {'records': 0, 'inside_padded_window': 0, 'inside_execution_interval': 0}
    for line in sensor.splitlines():
        event = json.loads(line)
        stamp = datetime.fromisoformat(event['timestamp'])
        check(stamp.tzinfo is not None, 'sensor timezone absent')
        event_time = stamp.timestamp()
        totals['records'] += 1
        totals['inside_padded_window'] += left <= event_time < right
        totals['inside_execution_interval'] += left+2 <= event_time < right-4
    return {'schema': 'Lab02-cam-one-step-timing/1', 'scenario': '7', 'event_id': '1',
            'record': 'https://zenodo.org/records/18861762', 'source_revision': CAM_COMMIT, 'csv_sha256': TABLE,
            'zip_directory_sha256': DIRECTORY, 'member_sha256': dict(zip(paths, [sha256(d).hexdigest() for d in (source, output, sensor)])),
            'reference_start_s': left+2, 'reference_end_s_whole_second': right-4, 'extraction_start_s': left,
            'extraction_end_s': right, 'sensor': totals, 'direct_workflow_binding': None,
            'independent_individual_q0_q5_scored_ticks': 0, 'controller_delivery_time': None}


if __name__ == '__main__':
    result = audit()
    path = Path(__file__).with_name('cam_primary.json')
    if path.exists():
        check(result == json.loads(path.read_bytes()), 'published aggregate differs')
    else:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    print(json.dumps(result, allow_nan=False))
