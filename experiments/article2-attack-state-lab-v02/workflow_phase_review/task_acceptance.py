"""Passive assignment qualifier. Acceptances are never evidence of benign intent.

All clocks are registration times at a single consumer. The caller must bind
the three feeds by transport before parsing. No outcome or phase enters here.
"""
from __future__ import annotations

from dataclasses import dataclass

INDEX = 'dispatch'
RECEIPT = 'accepted'
LOOKUP = 'reread'


@dataclass(frozen=True)
class Finding:
    unit: str | None
    status: str
    valid_until: int | None = None


def number(value):
    return type(value) is int and value >= 0


def text(value):
    return type(value) is str and bool(value.strip())


def qualify(attempt, allowed, records, *, at, max_age, refresh=True):
    """Compare the published dispatch to receiver state as of a strict cut.

    Each entry is (trusted local receipt, source, body). A body binds the
    attempt and the unique dispatch id plus its revision. Send one snapshot
    per feed, never a filtered history of positives. In particular a reread
    must use the current attempt, not a row located by the old id.
    """
    def held(reason):
        return Finding(None, reason)

    if not (type(attempt) is list and attempt and all(map(text, attempt))
            and type(allowed) is list and allowed and all(map(text, allowed))
            and len(allowed) == len(set(allowed))
            and number(at) and number(max_age) and max_age and type(refresh) is bool
            and type(records) is list):
        return held('invalid_scope')
    feeds = {}
    oldest = at
    try:
        for received, feed, body in records:
            if not number(received):
                return held('invalid_time')
            if received >= at:
                continue
            if feed not in (INDEX, RECEIPT, LOOKUP):
                return held('unregistered_source')
            if not refresh and feed == LOOKUP:
                continue
            if feed in feeds:
                return held('duplicate')
            fields = {'attempt','revision','transfer'}
            if feed != INDEX:
                fields.update(('active','unit'))
            if not (type(body) is dict and body.keys() == fields
                    and body['attempt'] == attempt and text(body['transfer'])
                    and number(body['revision']) and body['revision'] > 0):
                return held('unbound')
            if feed != INDEX:
                if body['active'] is not True:
                    return held('inactive')
                if body['unit'] not in allowed:
                    return held('foreign_unit')
            feeds[feed] = (received, body)
            oldest = min(oldest, received)
        if not (INDEX in feeds and RECEIPT in feeds and (not refresh or LOOKUP in feeds)):
            return held('incomplete')
        if at >= oldest + max_age:
            return held('expired')
        ref = feeds[INDEX][1]
        for _, body in feeds.values():
            if any(body[key] != ref[key] for key in ('transfer','revision')):
                return held('different_revision')
        unit = feeds[RECEIPT][1]['unit']
        if refresh:
            if feeds[LOOKUP][0] <= max(feeds[INDEX][0], feeds[RECEIPT][0]):
                return held('unordered_read')
            if feeds[LOOKUP][1]['unit'] != unit:
                return held('different_unit')
        return Finding(unit, 'checked' if refresh else 'reported', oldest + max_age)
    except (TypeError, KeyError, ValueError):
        return held('invalid_record')
