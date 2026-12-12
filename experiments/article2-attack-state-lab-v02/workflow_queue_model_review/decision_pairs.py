"""Reproduce the review's threshold collision and timely positive decisions from receiver logs."""
from collections import Counter
import gzip
import json
from pathlib import Path

from workflow_queue_admission_fit import fit
from workflow_queue_admission_fit.model import CODES, NAMES, Sensor, logit, sigmoid
from workflow_queue_sensor_restart.design import TICKS as RESTART_TICKS
from workflow_queue_transfer_review.design import BLACKOUT, PERIOD, TICKS
from .audit import HERE, MODEL_SHA, pinned_json
from .minimal_v1 import TRANSFER, TRANSFER_REPORT_PINS


def audit():
    frozen = pinned_json(fit.HERE/'frozen.json', MODEL_SHA)
    roots = [(TRANSFER/name, pin, TICKS, 'input_sha256') for name, pin in TRANSFER_REPORT_PINS.items()]
    roots.append((HERE.parent/'workflow_queue_sensor_restart/measured',
                  'e041997b389d01e8a7e7ebe3b88539cd93b3e506e97e096dd97a8d8f0058bfbd',
                  RESTART_TICKS, 'archive_sha256'))
    missing_index = NAMES.index('missing_admission')
    deltas, timely = [], {code: Counter() for code in CODES}
    missing = {code: Counter() for code in CODES}
    comparisons = sessions = 0
    for folder, report_pin, ticks, pin_key in roots:
        pins = pinned_json(folder/'result.json', report_pin)[pin_key]
        for name, digest in sorted(pins.items()):
            path = folder/name
            if fit.sha(path) != digest:
                raise ValueError(f'archive changed: {path.name}')
            record = json.loads(gzip.decompress(path.read_bytes()))
            sessions += 1
            sensor = Sensor(record['sid'], record['epoch'])
            for source, ingress, revision, items in record['source_reads']:
                if sensor.receive(sensor.sid, sensor.epoch, revision, source, ingress, items) != 'queued':
                    raise ValueError('invalid historical snapshot')
            received = {(mode, tick): (arrival, row) for arrival, mode, tick, issue, row in record['external']
                        if tick <= issue <= arrival}
            if len(received) != len(record['external']) or len(received) != 2*ticks:
                raise ValueError('invalid receiver grid')
            intervals = {c: [r[4:] for r in record['calls'] if r[1:3] == [c,3]] for c in CODES}
            for tick in range(PERIOD, (ticks+1)*PERIOD, PERIOD):
                x = sensor.features(tick)
                arrival, fitted = received['fit', tick]
                rule = received['rule', tick][1]['point']
                for code in CODES:
                    head = frozen['heads'][code]
                    probability = sigmoid(logit(head, x[code])/head['temperature'])
                    point = fitted['point'][code]
                    if (abs(fitted['probability'][code]-probability) > 1e-12
                            or point != int(probability >= head['threshold'])):
                        raise ValueError('reconstructed probability or point differs')
                    y = fit.label(intervals[code], tick)
                    comparisons += 1
                    if rule[code] != point:
                        deltas.append(dict(series=str(folder.relative_to(HERE.parent).as_posix()),
                                           archive=name, tick_ns=tick, code=code, point=point, rule=rule[code],
                                           features=x[code], probability=fitted['probability'][code], label=y))
                    if record.get('arm') == 'sensor_restart' and x[code][missing_index]:
                        missing[code][str(y)] += 1
                    if folder.name == 'measured_qpc' and y == 1:
                        tab = timely[code]
                        tab['all_active'] += 1
                        tab['all_detected'] += point
                        if not BLACKOUT[0] < tick <= BLACKOUT[1]:
                            tab['outside_active'] += 1
                            tab['outside_detected'] += point
                            on_time = point and arrival <= tick + PERIOD
                            tab['also_by_deadline'] += int(on_time)
                            tab['also_before_same_return'] += int(on_time and any(
                                inner <= tick <= arrival < finish for _,inner,finish,_ in intervals[code]))
    train_missing = Counter()
    for name,pin in frozen['development_input_sha256']['TRAIN'].items():
        path = fit.HERE/'measured/TRAIN'/name
        if fit.sha(path) != pin:
            raise ValueError('changed TRAIN input')
        for _, _, c, x, _, _ in fit.examples(json.loads(gzip.decompress(path.read_bytes()))):
            train_missing[c] += int(x[missing_index] != 0)
    return dict(binary_comparisons=comparisons, sessions=sessions, feature_names=NAMES, disagreements=deltas,
                missing_feature_in_train=dict(train_missing), missing_feature_weight={
                    c: h['weights'][missing_index] for c,h in frozen['heads'].items()},
                restart_labels_when_receipt_missing=missing, qpc_timely_positive=timely)


if __name__ == '__main__':
    result = audit()
    if result != json.loads(Path(__file__).with_suffix('.json').read_bytes()):
        raise ValueError('results differ from the published comparison')
    print(f"{result['binary_comparisons']} binary decisions, {len(result['disagreements'])} differences")
