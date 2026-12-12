"""Stateless operator view of W-Q2-stream/1 decisions; NDJSON in and out."""
import json
import math
import sys


VERSION = 'W-Q2-operator/1'
SOURCE_VERSION = 'W-Q2-stream/1'
MAX_AGE_NS = 18_000_000
GAPS = frozenset(('no_received_sample','queue_sample_failed','malformed_receipt','stale_sample'))
MAX_LINE = 16_384


def check(ok, text):
    if not ok:
        raise ValueError(text)


def pair(value):
    return type(value) is dict and value.keys() == {'A','B'}


def probabilities(value):
    return pair(value) and all(type(x) in (float,int) and 0 <= x <= 1 and math.isfinite(x)
                               for x in value.values())


def verify_binding(binding):
    check(type(binding) in (list, tuple) and len(binding) == 8, 'missing session binding')
    run, group, sid, boot, clock, pid, start, origin = binding
    check(type(run) is str and run and type(group) is int and group >= 0
          and type(sid) is str and len(sid) == 32 and all(ch in '0123456789abcdef' for ch in sid)
          and type(boot) is str and boot and clock == 'CLOCK_MONOTONIC'
          and type(pid) is int and pid > 0 and type(start) is int and start >= 0
          and type(origin) is int and origin >= 0, 'invalid session binding')


def operator_view(decision):
    """Keep the upstream binary estimates, distinguish evidence from a prior."""
    check(type(decision) is dict and decision.get('type')=='decision'
          and decision.get('stream_version')==SOURCE_VERSION,'unsupported decision type/version')
    required = {'point','reason','decision_basis','measured_probability','assumed_prevalence',
                'tick_id','tick_ns','binding','age_ns'}
    check(required <= decision.keys(),'incomplete decision')
    point = decision['point']
    check(pair(point) and all(type(x) is int and x in (0,1) for x in point.values()),
          'expected two binary state estimates')
    tick, binding = decision['tick_ns'], decision['binding']
    verify_binding(binding)
    check(type(tick) is int and tick > binding[-1]
          and decision['tick_id']==f'g{binding[1]:03d}/{binding[2]}/{tick}', 'inconsistent session or tick identity')
    age = decision['age_ns']
    reason = decision['reason']
    source = decision['decision_basis']
    measured = decision['measured_probability']
    assumed = decision['assumed_prevalence']
    if source=='fresh_queue':
        check(reason is None and type(age) is int and 0<=age<=MAX_AGE_NS
              and probabilities(measured) and assumed is None,'conflicting fresh-source fields')
        missing = False
    elif source=='train_prevalence':
        check(type(reason) is str and reason in GAPS and pair(measured)
              and all(x is None for x in measured.values()) and probabilities(assumed),
              'conflicting missing-source fields')
        if reason=='no_received_sample':
            check(age is None,'unreceived sample cannot have an age')
        elif reason=='stale_sample':
            check(type(age) is int and age>MAX_AGE_NS,'invalid stale receipt age')
        else:
            check(type(age) is int and age>=0,'invalid failed receipt age')
        missing = True
    else:
        raise ValueError('unknown decision basis')
    return {'type':'operator_state','view_version':VERSION,'source_version':SOURCE_VERSION,
            'binding':list(binding),'tick_id':decision['tick_id'],'tick_ns':tick,
            'point':dict(point),'telemetry_unavailable':missing,'reason':reason,
            'activity_evidence':'unknown' if missing else 'observed',
            'activity_label':'Активность по измерениям неизвестна' if missing else 'Оценка по свежей телеметрии',
            'decision_basis':source,'age_ns':age}


def distinct_fields(pairs):
    value = {}
    for k,v in pairs:
        check(k not in value, 'duplicate JSON field')
        value[k]=v
    return value


def invalid_number(value):
    raise ValueError('invalid JSON number '+value)


def filter_lines(pipe, output):
    """Invalid frames produce explicit errors on stdout and a nonzero final status."""
    errors = 0
    n = 0
    while True:
        raw = pipe.readline(MAX_LINE+1)
        if not raw:
            return 2 if errors else 0
        n+=1
        try:
            if len(raw)>MAX_LINE:
                while raw and not raw.endswith(b'\n'):
                    raw = pipe.readline(MAX_LINE+1)
                raise ValueError('oversized input line')
            value=json.loads(raw,object_pairs_hook=distinct_fields,parse_constant=invalid_number)
            if type(value) is dict and value.get('type') in ('ready','receipt_status','stopped'):
                # Lifecycle and receipt feedback are distinctly typed, never estimates.
                result={'type':'upstream_event','event_type':value['type']}
                if value['type']=='receipt_status':
                    check(isinstance(value.get('status'),str),'invalid receipt status')
                    result['status']=value['status']
                else:
                    verify_binding(value.get('binding'))
                    result['binding']=value['binding']
            else:
                result=operator_view(value)
        except (ValueError,TypeError,OverflowError,RecursionError) as exc:
            errors+=1
            result={'type':'format_error','line':n,'reason':str(exc)}
        output.write((json.dumps(result,ensure_ascii=True,allow_nan=False,separators=(',',':'))+'\n').encode())
        output.flush()


if __name__=='__main__':
    sys.exit(filter_lines(sys.stdin.buffer,sys.stdout.buffer))
