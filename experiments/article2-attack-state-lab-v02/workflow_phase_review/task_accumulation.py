"""Passive prefix inference from two monitored writes. No plan, labels or neighboring tasks."""
from hashlib import sha256
from .evaluate import natural
from .relation import PHASES


def _prefix(identity, events, tick, ttl):
    if (set(identity) != {'session','task','operation','resource','version'} or
            not all(isinstance(identity[k], str) and identity[k] for k in ('session','task','operation'))
            or not natural(identity['version']) or identity['version'] == 0
            or identity['resource'] not in ('file','directory') or not natural(tick)
            or not natural(ttl) or ttl == 0 or len(events) != 2):
        return None
    prior, size, seen, measurements, expected = -1, 0, set(), [], []
    for part, (read, write) in enumerate(events, 1):
        for item, peer in [(read,'reader'),(write,'consumer')]:
            if (item['peer'] != peer or not natural(item['sent_ns']) or not natural(item['arrived_ns'])
                    or not prior <= item['sent_ns'] <= item['arrived_ns'] < tick < item['sent_ns'] + ttl):
                return None
            prior = item['arrived_ns']
            r = item['reply']
            if (not natural(r['version']) or not all(r[k] == v for k,v in identity.items())
                    or not isinstance(r['nonce'],str) or not r['nonce'] or r['nonce'] in seen):
                return None
            seen.add(r['nonce'])
        a, b = read['reply'], write['reply']
        if (a['op'] != 'deliver' or not natural(a['parts']) or a['parts'] != part
                or not natural(b['part']) or b['part'] != part or not natural(b['measured_bytes'])):
            return None
        payload = bytes.fromhex(a['data'])
        if not payload or sha256(payload).hexdigest() != a['sha256'] or a['sha256'] != b['sha256']:
            return None
        size += len(payload)
        expected.append(size)
        measurements.append(b['measured_bytes'])
    if measurements == expected:
        return 'accumulating'
    if measurements == [0,0]:
        return 'no_observed_file'
    return None


def infer(identity, events, tick, ttl):
    """Report a falsifiable lab hypothesis separately from the supported set.

    A task may accumulate authorized data or keep incident data in memory.
    Transport authenticity and correspondence to requests are checked by the caller.
    """
    try:
        behavior = _prefix(identity, events, tick, ttl)
    except (KeyError, TypeError, ValueError):
        behavior = None
    guess = list(PHASES)
    if behavior == 'accumulating':
        guess = ['q5' if identity['resource'] == 'file' else 'q3']
    elif behavior == 'no_observed_file':
        guess = ['q0']
    return dict(behavior=behavior or 'insufficient_evidence', hypothesis=guess,
                phases=list(PHASES), automatic_defender_action_authorized=False)
