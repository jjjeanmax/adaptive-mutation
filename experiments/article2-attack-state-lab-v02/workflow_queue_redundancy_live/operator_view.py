"""Stateless NDJSON operator view for the primary and dual W-Q2 streams."""
import json
import sys

from workflow_queue_v2 import operator_view as base
from .continuous import EPOCH, VERSION as CONSUMER_VERSION
from .selector import MODES, stream


VERSION = 'W-Q2-dual-operator/1'


def operator_event(row):
    base.check(type(row) is dict, 'expected a stream event')
    kind = row.get('type')
    if kind == 'decision':
        mode = row.get('mode')
        base.check(mode in MODES, 'decision mode must be primary or dual')
        return {**base.operator_view(row), 'view_version':VERSION, 'mode':mode}

    base.check(kind in ('ready','receipt_status','stopped'), 'unsupported upstream event')
    base.check('mode' not in row, 'mode is only defined on individual decisions')
    result = {'type':'upstream_event', 'event_type':kind, 'view_version':VERSION}
    if 'binding' in row or kind != 'receipt_status':
        base.verify_binding(row.get('binding'))
        result['binding'] = list(row['binding'])
    if kind == 'ready':
        base.check(row.get('version') == CONSUMER_VERSION, 'unsupported consumer version')
        base.check((row.get('model_sha256'),row.get('policy_sha256')) == (stream.MODEL_SHA,stream.POLICY_SHA)
                   and type(row.get('source_sid')) is int and row['source_sid'] >= 0
                   and type(row.get('epoch')) is str and EPOCH.fullmatch(row['epoch']),
                   'invalid consumer enrollment or artifact pins')
        result['consumer_version'] = row['version']
        for field in ('source_sid','epoch','model_sha256','policy_sha256'):
            result[field] = row[field]
    elif kind == 'receipt_status':
        base.check(type(row.get('status')) is str, 'invalid receipt status')
        result['status'] = row['status']
        for field in ('channel','diagnostic'):
            if field in row:
                result[field] = row[field]
    return result


def filter_lines(pipe, output):
    """Keep reading after a malformed frame; exit 2 if any input frame was invalid."""
    errors = 0
    line = 0
    while raw := pipe.readline(base.MAX_LINE+1):
        line += 1
        try:
            if len(raw) > base.MAX_LINE:
                while raw and not raw.endswith(b'\n'):
                    raw = pipe.readline(base.MAX_LINE+1)
                raise ValueError('oversized input line')
            row = json.loads(raw, object_pairs_hook=base.distinct_fields, parse_constant=base.invalid_number)
            result = operator_event(row)
            record = json.dumps(result,ensure_ascii=True,allow_nan=False,separators=(',',':'))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError) as exc:
            errors += 1
            record = json.dumps({'type':'format_error','line':line,'reason':str(exc)}, ensure_ascii=True)
        output.write((record+'\n').encode())
        output.flush()
    return 2 if errors else 0


if __name__ == '__main__':
    sys.exit(filter_lines(sys.stdin.buffer,sys.stdout.buffer))
