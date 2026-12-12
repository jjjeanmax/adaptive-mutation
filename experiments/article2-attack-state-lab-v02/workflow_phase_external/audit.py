"""Reproduce the external scenario-timing audit from immutable, passive source data."""
import argparse
from collections import Counter
import csv
from hashlib import md5, sha256
from io import BytesIO, StringIO
import json
import math
from pathlib import Path
import struct
from urllib.request import Request, urlopen
import zipfile
import zlib


HERE = Path(__file__).resolve().parent
RECORD = 'https://zenodo.org/records/8263181'
CAM_COMMIT = '42bbd2cf8409f64a1e6c8fc936c91725e8c558b2'
CAM_LABELS = f'https://raw.githubusercontent.com/ait-aecid/attack-manifestations-interpretation/{CAM_COMMIT}/labels.json'
ARCHIVE_SIZE = 96202946
MEMBER = 'fox_aminer.json'
MEMBER_SHA = '3de2f6d87c843b99dbc5ca3d5225fcd42f60938187d6391dc33d01c216fffcb4'
LABEL_SHA = '633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0'
CAM_SHA = 'cc27fee6d78b6de3d5d2172b334269bbcd9747dac80b6882e8982229b2540afe'


def check(ok, message):
    if not ok:
        raise ValueError(message)


def fetch_pinned(address, limit, digest):
    with urlopen(address, timeout=30) as response:
        data = response.read(limit+1)
    check(len(data) <= limit and sha256(data).hexdigest() == digest, 'external input changed')
    return data


def byte_range(start, end):
    """Fetch one verified range without falling back to a full archive download."""
    address = f'{RECORD}/files/ait_ads.zip?download=1&range={start}-{end}'
    request = Request(address, headers={'Range':f'bytes={start}-{end}'})
    with urlopen(request, timeout=30) as response:
        check(response.status == 206 and response.headers.get('Content-Range') ==
              f'bytes {start}-{end}/{ARCHIVE_SIZE}', 'server did not return the registered byte range')
        data = response.read(end-start+2)
    check(len(data) == end-start+1, 'truncated archive range')
    return data


def archived_member():
    tail = byte_range(ARCHIVE_SIZE-65536, ARCHIVE_SIZE-1)
    end = tail.rfind(zipfile.stringEndArchive)
    check(end >= 0, 'ZIP central directory missing')
    magic, disk, directory_disk, current, total, size, offset, _ = struct.unpack_from('<4s4H2LH',tail,end)
    check(disk == directory_disk == 0 and current == total and size <= end and
          offset + size == ARCHIVE_SIZE-65536+end, 'unsupported ZIP directory')
    # Keep offsets from the original directory. Only the small directory is loaded locally.
    directory = tail[end-size:end] + struct.pack('<4s4H2LH',magic,0,0,total,total,size,0,0)
    with zipfile.ZipFile(BytesIO(directory)) as manifest:
        member = manifest.getinfo(MEMBER)
    check(member.file_size == 8879125 and member.compress_size == 244738 and
          member.compress_type == zipfile.ZIP_DEFLATED, 'unexpected archive member')
    head = byte_range(member.header_offset, member.header_offset+29)
    check(head.startswith(zipfile.stringFileHeader), 'invalid member header')
    filename_len, extra_len = struct.unpack_from('<HH',head,26)
    start = member.header_offset + 30 + filename_len + extra_len
    compressed = byte_range(start, start+member.compress_size-1)
    inflater = zlib.decompressobj(-15)
    data = inflater.decompress(compressed, member.file_size+1)
    check(inflater.eof and len(data) == member.file_size and not inflater.unused_data and
          zlib.crc32(data) == member.CRC and sha256(data).hexdigest() == MEMBER_SHA, 'member digest mismatch')
    return data


def summarize_ait(raw_labels, raw_alerts):
    reader = csv.DictReader(StringIO(raw_labels.decode('utf-8')))
    check(reader.fieldnames == ['scenario','attack','start','end'], 'unexpected label schema')
    rows = [(r['scenario'],r['attack'],float(r['start']),float(r['end'])) for r in reader]
    check(all(math.isfinite(s) and math.isfinite(e) and s < e for _,_,s,e in rows), 'invalid step interval')
    counts = Counter(scenario for scenario,_,_,_ in rows)
    overlapping = sum(s==p and max(a,c)<min(b,d) for i,(s,_,a,b) in enumerate(rows) for p,_,c,d in rows[:i])
    fox = [(label,start,end) for scenario,label,start,end in rows if scenario=='fox']
    matched, detection_clock_matches, alerts, equal_clocks = Counter(), 0, 0, 0
    for raw in raw_alerts.splitlines():
        observation = json.loads(raw)['LogData']
        # Only the two time fields are used. Do not retain or export log bodies.
        times = observation['Timestamps']
        detector_times = observation['DetectionTimestamp']
        check(isinstance(times,list) and isinstance(detector_times,list) and len(times)==len(detector_times)==1
              and all(type(t) in (float,int) and math.isfinite(t) for t in (times[0],detector_times[0])),
              'expected one valid log-event time and one detector time')
        detected = detector_times[0]
        equal_clocks += times[0] == detected
        for label, start, end in fox:
            if start <= times[0] < end:
                matched[label] += 1
            detection_clock_matches += start <= detected < end
        alerts += 1
    check(overlapping == 0 and len({label for label,_,_ in fox}) == len(fox),
          'scenario overlap requires a different denominator')
    return {'intervals':len(rows), 'scenarios':len(counts),'distinct_step_labels':len({r[1] for r in rows}),
            'overlapping_within_scenario_pairs':overlapping,
            'intervals_with_integral_second_boundaries':sum(s.is_integer() and e.is_integer() for _,_,s,e in rows),
            'scan_intervals_all_scenarios':{label:sum(r[1]==label for r in rows)
                                            for label in ('network_scans','service_scans')},
            'fox':{'scheduled_intervals':len(fox),'alerts':alerts,'one_log_timestamp':alerts,
                   'detector_timestamp_equals_log_event':equal_clocks,
                   'intervals_with_any_alert_by_log_timestamp':len(matched),
                   'alerts_in_any_interval_by_log_timestamp':sum(matched.values()),
                   'alerts_in_any_interval_by_forensic_detection_timestamp':detection_clock_matches,
                   'alerts_in_scan_interval_by_log_timestamp':{name:matched[name] for name in ('network_scans','service_scans')}}}


def audit():
    data = fetch_pinned(f'{RECORD}/files/labels.csv?download=1',8192,LABEL_SHA)
    check(md5(data).hexdigest()=='60ff33796c77fd2136c4d1a4bc841bd9','Zenodo label checksum differs')
    ait = summarize_ait(data,archived_member())
    catalog = json.loads(fetch_pinned(CAM_LABELS,800000,CAM_SHA))
    cam = {'entries':len(catalog),'variants':len({v['scenario_variant'] for v in catalog.values()}),
           'unique_variant_step':len({(v['scenario_variant'],v['event_id']) for v in catalog.values()}),
           'entries_with_execution_start':sum(bool(v['attackmate'].get('start-datetime')) for v in catalog.values()),
           'entries_with_execution_end_field':sum('end-datetime' in v['attackmate'] for v in catalog.values())}
    return {'schema':'Lab02-external-phase-source-audit/1',
            'ait_ads':{'record':RECORD,'labels_sha256':LABEL_SHA,'member':MEMBER,'member_sha256':MEMBER_SHA,**ait},
            'cam_lds':{'record':'https://zenodo.org/records/18861762','catalog_commit':CAM_COMMIT,
                       'catalog_sha256':CAM_SHA,**cam},
            'independent_current_task_q0_q5_scored_ticks':0,
            'task_phase_accuracy':None,'paired_timely_phase_improvement':None}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true',help='create a new aggregate result file')
    args = parser.parse_args()
    result = audit()
    filename = HERE/'result.json'
    if args.save:
        with filename.open('x',encoding='utf-8',newline='\n') as out:
            out.write(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n')
    else:
        check(result == json.loads(filename.read_bytes()),'stored aggregates differ')
    print(json.dumps(result,ensure_ascii=False,allow_nan=False))
