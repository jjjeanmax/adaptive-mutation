"""Reproduce the registered AIT-ADS scenario-level evaluation using only archived alert times."""
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
import math
from pathlib import Path
import struct
import zipfile
import zlib

from workflow_phase_external.audit import ARCHIVE_SIZE, RECORD, byte_range, check, fetch_pinned


HERE = Path(__file__).resolve().parent
PROTOCOL_SHA = 'c4cb9ca18faaa33e31d38697e8cd08a5276b9eb868cee0c59c70042b06769a8a'
POLICIES = ('burst', 'always_negative', 'always_positive')


def protocol():
    raw = (HERE / 'protocol.json').read_bytes()
    # Git on Windows can materialise text with CRLF.
    check(sha256(raw.replace(b'\r\n', b'\n')).hexdigest() == PROTOCOL_SHA, 'registered protocol changed')
    return json.loads(raw)


def archive_directory(params):
    tail = byte_range(ARCHIVE_SIZE - 65536, ARCHIVE_SIZE - 1)
    end = tail.rfind(zipfile.stringEndArchive)
    check(end >= 0, 'ZIP directory missing')
    magic, disk, directory_disk, count, total, size, offset, _ = struct.unpack_from('<4s4H2LH', tail, end)
    check(disk == directory_disk == 0 and count == total and size <= end and
          offset + size == ARCHIVE_SIZE - 65536 + end, 'unsupported ZIP directory')
    directory = tail[end-size:end]
    check(sha256(directory).hexdigest() == params['zip_directory_sha256'], 'ZIP directory changed')
    with zipfile.ZipFile(BytesIO(directory + struct.pack('<4s4H2LH', magic, 0, 0, total, total, size, 0, 0))) as archive:
        return {entry.filename: entry for entry in archive.infolist()}


def alert_member(info):
    check(info.compress_type == zipfile.ZIP_DEFLATED and
          0 < info.compress_size < info.file_size < 12_000_000, 'unexpected archive member')
    header = byte_range(info.header_offset, info.header_offset + 29)
    check(header.startswith(zipfile.stringFileHeader), 'member header missing')
    name_size, extra_size = struct.unpack_from('<HH', header, 26)
    start = info.header_offset + 30 + name_size + extra_size
    compressed = byte_range(start, start + info.compress_size - 1)
    inflater = zlib.decompressobj(-15)
    data = inflater.decompress(compressed, info.file_size + 1)
    check(inflater.eof and len(data) == info.file_size and not inflater.unused_data and
          zlib.crc32(data) == info.CRC, 'member checksum differs')
    return data


def predict(data, params):
    period = params['decision_period_s']
    check(period == params['prediction_window_s'], 'prediction window must equal grid width')
    per_window = {}
    first, last = math.inf, -math.inf
    for line in data.splitlines():
        event = json.loads(line)['LogData']['Timestamps']
        check(isinstance(event, list) and len(event) == 1 and
              type(event[0]) in (int, float) and math.isfinite(event[0]), 'ambiguous event timestamp')
        time = event[0]
        first, last = min(first, time), max(last, time)
        next_tick = (math.floor(time / period) + 1) * period
        count, distinct_seconds = per_window.setdefault(next_tick, (0, set()))
        distinct_seconds.add(math.floor(time))
        per_window[next_tick] = (count + 1, distinct_seconds)
    check(first <= last, 'empty alert stream')
    first_tick = math.ceil((first + period) / period) * period
    last_tick = math.floor(last / period) * period
    predictions = {}
    for tick in range(first_tick, last_tick + 1, period):
        count, seconds = per_window.get(tick, (0, ()))
        predictions[tick] = count >= params['minimum_alerts'] and len(seconds) >= params['minimum_distinct_seconds']
    return predictions, (first, last), sum(count for count, _ in per_window.values())


def read_reference(raw, params):
    reader = csv.DictReader(StringIO(raw.decode('utf-8')))
    check(reader.fieldnames == ['scenario', 'attack', 'start', 'end'], 'unexpected label schema')
    keys = params['evaluation_scenarios']
    reference = {key: [] for key in keys}
    for row in reader:
        if row['scenario'] in reference and row['attack'] in params['positive_step_labels']:
            start, end = float(row['start']), float(row['end'])
            check(start.is_integer() and end.is_integer() and start < end, 'invalid reference interval')
            reference[row['scenario']].append((row['attack'], int(start), int(end)))
    return reference


def ratios(counts):
    tp, fp, tn, fn = (counts[k] for k in ('tp', 'fp', 'tn', 'fn'))
    sensitivity = tp / (tp + fn) if tp + fn else None
    specificity = tn / (tn + fp) if tn + fp else None
    balanced = (sensitivity + specificity) / 2 if sensitivity is not None and specificity is not None else None
    return dict(counts, sensitivity=sensitivity, specificity=specificity,
                ppv=tp / (tp + fp) if tp + fp else None, balanced_accuracy=balanced)


def counts_template():
    return dict(tp=0, fp=0, tn=0, fn=0)


def score(predictions, span, intervals, labels):
    counts = {method: counts_template() for method in POLICIES}
    for tick, estimate in predictions.items():
        active = any(start <= tick < end for _, start, end in intervals)
        for method, call in zip(POLICIES, (estimate, False, True)):
            key = ('tp' if active else 'fp') if call else ('fn' if active else 'tn')
            counts[method][key] += 1
    by_label = {label: dict(total=0, with_grid=0, with_burst=0,
                            outside_first_last_alert=0, first_burst_grid_offset_s=[]) for label in labels}
    for label, start, end in intervals:
        out = by_label[label]
        out['total'] += 1
        out['outside_first_last_alert'] += end <= span[0] or start > span[1]
        candidates = [t for t in predictions if start <= t < end]
        calls = [t for t in candidates if predictions[t]]
        out['with_grid'] += bool(candidates)
        out['with_burst'] += bool(calls)
        if calls:
            out['first_burst_grid_offset_s'].append(min(calls) - start)
    return {'scored_ticks': len(predictions), 'methods': {name: ratios(c) for name, c in counts.items()},
            'intervals_by_step': by_label}


def evaluate():
    params = protocol()
    members = archive_directory(params)
    frozen, metadata = {}, {}
    for scenario in params['evaluation_scenarios']:
        member = params['observation_member'].format(scenario=scenario)
        raw = alert_member(members[member])
        predictions, span, count = predict(raw, params)
        # All held-out scenario predictions are built before any reference join.
        prediction_bytes = ''.join(f'{t},{int(call)}\n' for t, call in predictions.items()).encode('ascii')
        metadata[scenario] = dict(member=member, member_sha256=sha256(raw).hexdigest(),
                                  prediction_sha256=sha256(prediction_bytes).hexdigest(), alerts=count,
                                  first_alert_s=span[0], last_alert_s=span[1])
        frozen[scenario] = predictions, span
    raw_labels = fetch_pinned(f'{RECORD}/files/labels.csv?download=1', 8192, params['labels_sha256'])
    ref = read_reference(raw_labels, params)
    cases = {s: dict(metadata[s], **score(*frozen[s], ref[s], params['positive_step_labels'])) for s in frozen}
    pooled, macros = {}, {}
    for method in POLICIES:
        pooled[method] = ratios({k: sum(c['methods'][method][k] for c in cases.values()) for k in counts_template()})
        valid = [c['methods'][method]['balanced_accuracy'] for c in cases.values()
                 if c['methods'][method]['balanced_accuracy'] is not None]
        macros[method] = {'contributing_scenarios': len(valid),
                          'mean_balanced_accuracy': sum(valid) / len(valid) if valid else None}
    main = pooled['burst']
    delta = (main['balanced_accuracy'] - pooled['always_negative']['balanced_accuracy']
             if main['balanced_accuracy'] is not None else None)
    return {'schema': 'Lab02-public-scenario-survey-result/1', 'protocol_sha256': PROTOCOL_SHA,
            'cases': cases, 'pooled': pooled, 'scenario_macro': macros, 'delta_balanced_accuracy': delta,
            'paired_vs_always_negative': {'burst_correct_only': main['tp'], 'always_negative_correct_only': main['fp']},
            'live_delivery_latency': None, 'independent_individual_q0_q5_scored_ticks': 0}


if __name__ == '__main__':
    result = evaluate()
    path = HERE / 'result.json'
    if path.exists():
        check(result == json.loads(path.read_bytes()), 'published result differs')
    else:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'cases'}, allow_nan=False))
