"""Purpose probes. Identifiers qualify an evidence item; none is a classification feature."""
from time import perf_counter_ns


CLASSES = ('maintenance', 'exercise')
PROFILES = ('queue', 'agreement', 'combined')


def estimate(binding, evidence, tick, profile):
    if profile not in PROFILES:
        raise ValueError('unknown profile')
    eligible = [event for event in evidence if event['target'] == binding['task']
                and event['binding'] == binding and event['available_ns'] < tick
                and event['source_ns'] <= event['available_ns']]
    active = any(event['kind'] == 'reading' for event in eligible)
    claims = {e['purpose'] for e in eligible if e['kind'] == 'agreement'
              and e['source_ns'] <= tick < e['expires_ns'] and e['purpose'] in CLASSES}
    if profile != 'queue' and len(claims) == 1 and (profile == 'agreement' or active):
        return sorted(claims)
    return list(CLASSES)


def serve_observer(conn):
    """This process receives routed telemetry only. A single cut is shared by all profiles."""
    events = []
    while True:
        op, msg = conn.recv()
        if op == 'stop':
            return
        if op == 'begin':
            bindings, events = msg, []
        elif op == 'ingest':
            available = perf_counter_ns()
            events.extend(dict(e, available_ns=available) for e in msg)
        elif op == 'predict':
            tick = perf_counter_ns()
            rows = {b['task']: {p: estimate(b, events, tick, p) for p in PROFILES} for b in bindings}
            conn.send((tick, rows))
        elif op == 'audit':
            conn.send(events)
        else:
            raise ValueError('unexpected command')
