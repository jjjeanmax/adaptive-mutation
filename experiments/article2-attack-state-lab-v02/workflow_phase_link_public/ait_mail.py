"""Passively join benign simulated mail-opening transitions to specific archived service requests."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen
import zipfile
import zlib

from .cert import require


SIZE = 7132670599
URL = 'https://zenodo.org/records/5789064/files/russellmitchell.zip'
ACTION = 'gather/ext_user_0/logs/sm.log'
FACTS = 'gather/ext_user_0/facts.json'
LOG = re.compile(rb'([^ ]+) [^ ]+ [^ ]+ \[([^\]]+)\] "(GET|POST) ([^ ]+) HTTP/[^"]+" ([0-9]+)')


def fetch(start, end):
    require(0 <= start <= end < SIZE and end-start < 4_000_000, 'unexpected byte range')
    url = f'{URL}?download=1&range={start}-{end}'
    with urlopen(Request(url, headers={'Range': f'bytes={start}-{end}'}), timeout=30) as f:
        require(f.status == 206 and f.headers.get('Content-Range') ==
                f'bytes {start}-{end}/{SIZE}', 'required range missing')
        data = f.read(end-start+2)
    require(len(data) == end-start+1, 'truncated range')
    return data


def directory():
    tail = fetch(SIZE-65536, SIZE-1)
    pos = tail.rfind(b'PK\x06\x06')
    require(pos >= 0, 'ZIP64 directory missing')
    _, _, _, _, disk, directory_disk, count, total, size, offset = struct.unpack_from('<4sQ2H2L4Q', tail, pos)
    require(disk == directory_disk == 0 and count == total < 65535 and
            offset+size == SIZE-65536+pos, 'unsupported ZIP64 directory')
    content = fetch(offset, offset+size-1)
    footer = struct.pack('<4s4H2LH', zipfile.stringEndArchive, 0, 0, total, total, size, 0, 0)
    with zipfile.ZipFile(BytesIO(content+footer)) as z:
        return {member.filename: member for member in z.infolist()}


def extract(info):
    require(0 < info.compress_size < info.file_size < 12_000_000 and info.compress_type == zipfile.ZIP_DEFLATED,
            'unexpected archive member')
    head = fetch(info.header_offset, info.header_offset+29)
    require(head.startswith(zipfile.stringFileHeader), 'member header missing')
    start = info.header_offset+30+sum(struct.unpack_from('<HH', head, 26))
    packed = fetch(start, start+info.compress_size-1)
    inflater = zlib.decompressobj(-15)
    data = inflater.decompress(packed, info.file_size+1)
    require(inflater.eof and len(data) == info.file_size and not inflater.unused_data and
            zlib.crc32(data) == info.CRC, 'archive member differs')
    return data


def audit():
    members = directory()
    hashes = {}

    def read(name):
        data = extract(members[name])
        hashes[name] = sha256(data).hexdigest()
        return data

    ips = set(json.loads(read(FACTS))['ansible_all_ipv4_addresses'])
    actions = defaultdict(dict)
    peers = defaultdict(set)
    for line in read(ACTION).splitlines():
        event = json.loads(line)
        if event.get('transition') != 'horde_open_mail' or event.get('message') not in ('Opening mail', 'Opened mail'):
            continue
        key = event['run'], event['transition_id']
        label = event['message']
        require(label not in actions[key], 'duplicate controller boundary')
        actions[key][label] = event['mail']['mailbox'], event['mail']['buid'], event['timestamp']
    raw_requests = []
    checked, from_client = 0, 0
    for name in sorted(n for n in members if n.startswith('gather/') and n.endswith('/horde-access.log')):
        for line_num, line in enumerate(read(name).splitlines()):
            checked += 1
            row = LOG.match(line)
            if not row or row[1].decode() not in ips:
                continue
            from_client += 1
            uri = urlsplit(row[4].decode(errors='replace'))
            query = parse_qs(uri.query)
            if row[3] != b'GET' or uri.path != '/imp/dynamic.php' or query.get('page') != ['message']:
                continue
            if len(query.get('buid', [])) != 1 or len(query.get('mailbox', [])) != 1:
                continue
            second = datetime.strptime(row[2].decode(), '%d/%b/%Y:%H:%M:%S %z').timestamp()
            raw_requests.append((query['mailbox'][0], query['buid'][0], second, int(row[5]), name, line_num))
    unique, contained, successful = 0, 0, 0
    require(len({k[0] for k in actions}) == 1, 'release requires one controller run')
    ordered = sorted(actions.items(), key=lambda item: item[1]['Opening mail'][2])
    require(len({v['Opening mail'][2] for _, v in ordered}) == len(ordered), 'ambiguous ordinal assignment')
    origin = ordered[0][1]['Opening mail'][2]
    transitions = []
    for ordinal, (key, data) in enumerate(ordered, start=1):
        box, uid, start = data['Opening mail']
        end_box, end_uid, end = data['Opened mail']
        require(box and uid and (box, uid) == (end_box, end_uid) and start < end, 'invalid object/boundaries')
        matched = [req for req in raw_requests if req[:2] == (box, uid) and req[2] < end and start < req[2]+1]
        for req in matched:
            peers[req[-2:]].add(key)
        if len(matched) == 1:
            unique += 1
            req = matched[0]
            successful += req[3] == 200
            contained += start <= req[2] and req[2]+1 <= end
        joint = {'schema': 'Lab02-AIT-task-transition/1', 'controller_run': 'run-01',
                 'task': f'task-{ordinal:03}', 'task_kind': 'open_mail_message',
                 'origin': 'published_normal_user_simulation', 'web_session_id': None,
                 'clock_origin': 'first_selected_controller_task_start', 'cross_host_clock_offset_bound_us': None,
                 'controller_clock_accuracy_us': None, 'service_timestamp_granularity_us': 1000000,
                 'server_request_matches': len(matched), 'phase_reference_scope': 'this_simulated_task_only',
                 'controller_receipt_time': None}
        for boundary, time in [('begin', start), ('end', end)]:
            row = dict(joint, boundary=boundary, boundary_us=round((time-origin)*1000000),
                       state_after='open_mail_in_progress' if boundary == 'begin' else 'unknown',
                       scoped_q_after='q0' if boundary == 'begin' else None)
            if len(matched) == 1:
                lower = round((matched[0][2]-origin)*1000000)
                row.update(request_second_us=[lower, lower+1000000], http_status=matched[0][3])
            transitions.append(row)
    require(all(len(targets) == 1 for targets in peers.values()), 'shared request cannot be published as unique')
    transitions.sort(key=lambda t: (t['boundary_us'], t['task']))
    summary = {'schema': 'Lab02-AIT-benign-mail-object-link/1', 'source': URL, 'member_sha256': hashes,
            'controller_runs': len({k[0] for k in actions}), 'same_object_open_close_intervals': len(actions),
            'service_rows_examined': checked, 'parsable_rows_from_client_address': from_client,
            'open_message_requests_from_client': len(raw_requests), 'intervals_with_one_matching_request': unique,
            'service_rows_matching_exactly_one_interval': sum(len(v) == 1 for v in peers.values()),
            'whole_request_second_contained_for_unique_matches': contained, 'unique_matches_http_200': successful,
            'direct_request_to_transition_uuid_join': False, 'individual_attack_phase_scored_ticks': 0}
    return summary, transitions


if __name__ == '__main__':
    result, transitions = audit()
    path = Path(__file__).with_name('ait_mail.json')
    transition_path = path.with_suffix('.jsonl')
    text = ''.join(json.dumps(row, sort_keys=True, allow_nan=False) + '\n' for row in transitions)
    if transition_path.exists():
        require(text == transition_path.read_text(encoding='utf-8'), 'published transitions differ')
    if path.exists():
        require(result == json.loads(path.read_bytes()), 'published aggregate differs')
    else:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    if not transition_path.exists():
        with transition_path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(text)
    print(json.dumps(result))
