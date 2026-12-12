"""Verify an analyst-to-event link from a fixed public 64 KiB prefix, emitting only counts."""
from hashlib import sha256
import json
from pathlib import Path
import struct
from urllib.request import Request, urlopen
import zlib


REV = '64c9f9b2e1a15bf3c2789d89d93dc0724cb0d4fa'
REPO = 'https://github.com/AT03380/optc-labels/blob/' + REV
URL = 'https://raw.githubusercontent.com/AT03380/optc-labels/' + REV + '/tasks/tasks.zip'
PIN = '3095fd347e6e3b40fe4e7fc0570be2de58f01cf89ccbd956b7e2e4f8da87ba72'
OFFICIAL = 'https://github.com/FiveDirections/OpTC-data/blob/5b108604f11f767aa11ea79ff827595f3fad15fd'


def audit():
    with urlopen(Request(URL, headers={'Range':'bytes=0-65535'}), timeout=15) as response:
        if response.status != 206 or response.headers.get('Content-Range') != 'bytes 0-65535/12293620':
            raise ValueError('published prefix unavailable')
        data = response.read(65537)
    if sha256(data).hexdigest() != PIN or data[:4] != b'PK\x03\x04' or struct.unpack_from('<H', data, 8)[0] != 8:
        raise ValueError('unsupported research artifact')
    header = 30 + sum(struct.unpack_from('<HH', data, 26))
    payload = zlib.decompressobj(-15).decompress(data[header:], 2_000_000).decode()
    if not payload.lstrip().startswith('['):
        raise ValueError('missing task array')
    cursor = payload.index('[') + 1
    counts = dict(complete_analyst_cards=0, cards_with_embedded_raw_record=0,
                  cards_with_matching_event_actor_object=0,
                  matched_cards_with_malicious_and_ground_labels_and_red_team_note=0,
                  cards_with_analyst_task_id_in_raw_top_level_values=0)
    while cursor < len(payload):
        while cursor < len(payload) and (payload[cursor].isspace() or payload[cursor] == ','):
            cursor += 1
        try:
            row, cursor = json.JSONDecoder().raw_decode(payload, cursor)
        except json.JSONDecodeError:
            break
        counts['complete_analyst_cards'] += 1
        raw = []
        for embedded in row.get('raw') or []:
            item = json.loads(embedded) if isinstance(embedded,str) else embedded
            if isinstance(item,dict):
                raw.append(item)
        counts['cards_with_embedded_raw_record'] += bool(raw)
        fields = [('event_id','id'),('actor_id','actorID'),('object_id','objectID')]
        exact = any(all(row.get(a) and row[a] == item.get(b) for a,b in fields) for item in raw)
        counts['cards_with_matching_event_actor_object'] += exact
        counts['matched_cards_with_malicious_and_ground_labels_and_red_team_note'] += bool(
            exact and {'malicious','ground'} <= set(row['labels']) and row.get('log'))
        counts['cards_with_analyst_task_id_in_raw_top_level_values'] += any(
            row.get('task_id') and row['task_id'] in item.values() for item in raw)
    return {
        'schema':'Lab02-OpTC-posthoc-event-link/1','official_report':OFFICIAL+'/OpTCRedTeamGroundTruth.pdf',
        'official_record_schema':OFFICIAL+'/ecar.md','analyst_data':REPO+'/tasks/tasks.zip',
        'analyst_task_id_assignment':REPO+'/labeler/tasks.go','range_bytes':[0,65535],
        'range_sha256':PIN,'counts':counts,'sampling':'fixed ordered archive prefix; no extrapolation',
        'identity':'Match uses a preserved copy of an eCAR event embedded by later investigators. '
                   'The labeling interface assigns a new UUIDv4 to an annotation task.',
        'validated_live_assignment_and_independent_interval':False,'lab02_phase_ground_truth':None,
        'confirmed_corporate_incident':False,'guard_decisions_measured':0,
    }


if __name__ == '__main__':
    result = audit()
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        if json.loads(path.read_bytes()) != result:
            raise ValueError('published aggregate differs')
    else:
        with path.open('x',encoding='utf-8',newline='\n') as out:
            json.dump(result,out,indent=2,sort_keys=True)
            out.write('\n')
