"""Reproduce the CAM-LDS extraction-window audit. No archived commands or tools run here."""
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import re
from urllib.request import urlopen

from .cert import require
from workflow_phase_external import cam_primary


REVISION = '42bbd2cf8409f64a1e6c8fc936c91725e8c558b2'
TABLE = f'https://raw.githubusercontent.com/ait-aecid/attack-manifestations-interpretation/{REVISION}/attack_times.csv'
DIGEST = 'e300f508c5611e11a835d2dea575b152e85c9eed08ac3e945ec7f42cc0433d81'
LABEL_DIGEST = 'cc27fee6d78b6de3d5d2172b334269bbcd9747dac80b6882e8982229b2540afe'


def microseconds(text):
    value = Decimal(text) * 1_000_000
    require(value.is_finite() and value == value.to_integral_value(), 'unsupported timestamp precision')
    return int(value)


def overlaps(records):
    pairs = marked = touches = affected_runs = 0
    for rows in records.values():
        included = set()
        ordered = sorted((s, e) for _, s, e in rows if e > s)
        for i, (start, end) in enumerate(ordered):
            for j in range(i+1, len(ordered)):
                next_start, _ = ordered[j]
                if next_start > end:
                    break
                if next_start == end:
                    touches += 1
                else:
                    pairs += 1
                    included.update((i, j))
        marked += len(included)
        affected_runs += bool(included)
    return {'strictly_overlapping_pairs': pairs, 'participating_rows': marked,
            'affected_runs': affected_runs, 'touching_positive_duration_pairs': touches}


def source_example(csv_bytes):
    with urlopen(TABLE.replace('attack_times.csv', 'labels.json'), timeout=30) as f:
        labels_bytes = f.read(800001)
    require(sha256(labels_bytes).hexdigest() == LABEL_DIGEST, 'step directory changed')
    labels = json.loads(labels_bytes)
    infos = cam_primary.entries()
    start_bytes = cam_primary.member(infos['scenario_7/attacker/logs/attackmate.json'])
    output_bytes = cam_primary.member(infos['scenario_7/attacker/logs/output.log'])
    pins = {'step_catalog': LABEL_DIGEST, 'execution_start_log': sha256(start_bytes).hexdigest(),
            'execution_output_log': sha256(output_bytes).hexdigest()}
    require(pins['execution_start_log'] == '3bbf8329c5022f4a8f4dcd76536ac3ac8a7abc0177f805d495efad1ecabb407e' and
            pins['execution_output_log'] == '164c4167ab1f45e37c3cefa4098549263f67e3db6ac35e1c792fd5e24fc7d2c9', 'raw logs changed')
    outputs = defaultdict(list)
    for block in re.split(rb'(?m)(?=^--- \d{4}-)', output_bytes):
        stamp = re.match(rb'^--- (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)', block)
        key = re.search(rb'---\r?\n\r?\nCommand: ([^\r\n]*)', block)
        if stamp and key:
            time = datetime.strptime(stamp[1].decode(), '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
            outputs[key[1]].append(int(time.timestamp()) * 1_000_000)
    raw_steps = [json.loads(line) for line in start_bytes.splitlines()]
    window_rows = list(csv.DictReader(StringIO(csv_bytes.decode()), delimiter=';'))
    records, origin = [], None
    for ordinal in ('1', '2'):
        (descriptor,) = [v for v in labels.values() if v['scenario_variant']=='7' and v['event_id']==ordinal]
        identity = descriptor['attackmate']
        (actual,) = [s for s in raw_steps if s.get('start-datetime') == identity['start-datetime']
                     and s.get('cmd') == identity['cmd']]
        # Compare opaque equality only. Source payloads and object identifiers are never exported.
        original_time = datetime.fromisoformat(actual['start-datetime']).replace(tzinfo=timezone.utc)
        start = int(original_time.timestamp()) * 1_000_000 + original_time.microsecond
        (end_marker,) = outputs[actual['cmd'].split('\n',1)[0].encode()]
        (window,) = [v for v in window_rows if v['scenario']=='7' and v['event_id']==ordinal]
        if origin is None:
            origin = start
        common = {'schema': 'Lab02-CAM-original-step-boundary/1', 'run': 'run-01', 'task': f'step-0{ordinal}',
                  'service_session': None, 'service_request_id': None, 'individual_phase_q': None,
                  'reported_extraction_window_us': [microseconds(window['start'])-origin, microseconds(window['end'])-origin],
                  'clock_offset_bound_us': None, 'physical_duration_us': None}
        records.append(dict(common, boundary='logged_start', at_us=start-origin, encoded_granularity_us=1))
        records.append(dict(common, boundary='logged_output_completion', at_us=end_marker-origin,
                            encoded_granularity_us=1_000_000))
    return records, pins


def summarize(raw):
    reader = csv.reader(StringIO(raw.decode('utf-8')), delimiter=';')
    header = next(reader)
    fields = ['scenario', 'event_id', 'start', 'end']
    ix = [header.index(field) for field in fields]
    source = defaultdict(list)
    for row in reader:
        run, step, left, right = (row[i] for i in ix)
        require(run and step and len(row) == len(header), 'incomplete timing row')
        source[run].append((int(step), microseconds(left), microseconds(right)))

    durations = [e-s for rows in source.values() for _, s, e in rows]
    keys = Counter((run, step) for run, rows in source.items() for step, _, _ in rows)
    window_keys = {(run, step, start, end) for run, rows in source.items() for step, start, end in rows}
    rows_count = len(durations)
    six = 6_000_000
    # Step 1 and 2 of scenario 7 also have consecutive numerical reference IDs.
    ((_, s1, e1),) = [r for r in source['7'] if r[0] == 1]
    ((_, s2, e2),) = [r for r in source['7'] if r[0] == 2]
    return {'schema': 'Lab02-CAM-public-extraction-interval-audit/1',
            'concept_record': 'https://doi.org/10.5281/zenodo.18390560',
            'version_record': 'https://doi.org/10.5281/zenodo.18861762', 'times_url': TABLE,
            'times_sha256': DIGEST, 'authors_code_revision': REVISION,
            'timing_inputs_used': fields, 'runs': len(source), 'rows': rows_count,
            'distinct_run_step_pairs': len(keys), 'repeated_run_step_pairs': sum(v>1 for v in keys.values()),
            'rows_with_repeated_run_step': sum(v for v in keys.values() if v>1),
            'distinct_run_step_time_tuples': len(window_keys),
            'extraction_windows': {'positive_duration': sum(d>0 for d in durations),
                                   'zero_duration': durations.count(0), 'negative_duration': sum(d<0 for d in durations),
                                   'min_duration_us': min(durations), 'max_duration_us': max(durations), **overlaps(source)},
            'nominal_minus_six_seconds_only': {'negative': sum(d<six for d in durations),
                                               'zero': durations.count(six), 'positive':sum(d>six for d in durations)},
            'example': {'scenario_number': 7, 'adjacent_step_numbers': [1,2], 'first_window_us': e1-s1,
                        'second_window_us': e2-s2, 'between_extraction_windows_us': s2-e1},
            'physical_zero_duration_count': None, 'physical_overlapping_pairs': None,
            'service_session_or_request_key_in_selected_fields': False, 'individual_phase_scored_ticks': 0}


if __name__ == '__main__':
    with urlopen(TABLE, timeout=30) as f:
        raw = f.read(110001)
    require(len(raw) <= 110000 and sha256(raw).hexdigest() == DIGEST, 'pinned source changed')
    result = summarize(raw)
    path = Path(__file__).with_suffix('.json')
    boundaries, pins = source_example(raw)
    tape_path = path.with_suffix('.jsonl')
    tape = ''.join(json.dumps(row, sort_keys=True, allow_nan=False)+'\n' for row in boundaries)
    if tape_path.exists():
        require(tape_path.read_text(encoding='utf-8') == tape, 'boundary tape changed')
    else:
        with tape_path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(tape)
    if path.exists():
        require(result == json.loads(path.read_bytes()), 'published aggregate differs')
    else:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    print(json.dumps(result, allow_nan=False))
