"""Independent aggregate-only cross-check on BPI 2020 document projections.

Run with the directory of the three original XES gzip files.  Only the
permit projection enters the predictions.  Document traces enter the later
comparison only.  The shared event log is not independent incident evidence.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
from itertools import groupby
import json
from pathlib import Path
from typing import NamedTuple
import xml.etree.ElementTree as ET


DOCUMENTS = {
    'InternationalDeclarations': 'Declaration',
    'PrepaidTravelCost': 'Request For Payment',
}
REQUEST = 'Request Payment'
EVENT_KEYS = {'id', 'org:resource', 'concept:name', 'time:timestamp', 'org:role'}
OUTCOMES = ('matched', 'wrong', 'unknown', 'unresolved')


class Event(NamedTuple):
    identifier: str
    instant: datetime
    activity: str
    actor: str
    role: str


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(node):
    data = {}
    for item in node:
        if 'key' in item.attrib:
            name = item.get('key')
            check(name not in data, 'duplicate XES attribute')
            data[name] = item.get('value')
    return data


def read_traces(path, permit_key):
    """Compare UTC instants exactly, and use integer-second groups below."""
    with gzip.open(path, 'rb') as raw:
        for _, elem in ET.iterparse(raw, events=('end',)):
            if elem.tag.rsplit('}', 1)[-1] != 'trace':
                continue
            permit = fields(elem).get(permit_key)
            rows = []
            for entry in elem:
                if entry.tag.rsplit('}', 1)[-1] != 'event':
                    continue
                attrs = fields(entry)
                check(set(attrs) == EVENT_KEYS, 'unexpected XES event schema')
                check(bool(attrs['id']), 'missing event id')
                stamp = datetime.fromisoformat(attrs['time:timestamp'])
                check(stamp.tzinfo is not None, 'missing zone')
                rows.append(Event(attrs['id'], stamp.astimezone(timezone.utc),
                                  attrs['concept:name'], attrs['org:resource'], attrs['org:role']))
            elem.clear()
            yield permit, rows


def second(row):
    return row.instant.replace(microsecond=0)


def final(row, prefix):
    return row.actor == 'STAFF MEMBER' and row.activity.startswith(prefix + ' FINAL_APPROVED by ')


def permit_choices(rows):
    """Two predictors on the ordered permission log, without document identity."""
    latest = None
    available = True
    unused_count = 0
    possible = set()
    for _, items in groupby(sorted(rows, key=second), key=second):
        grants, requests = [], []
        for row in items:
            if row.activity == REQUEST:
                requests.append(row)
            elif any(final(row, kind) for kind in DOCUMENTS.values()):
                grants.append(row.identifier)
        choice = None
        if available:
            if requests and (grants or unused_count < len(requests)):
                available = False
            elif requests:
                if len(requests) == 1 and len(possible) == 1:
                    choice = next(iter(possible))
                unused_count -= len(requests)
                if not unused_count:
                    possible.clear()
            else:
                possible.update(grants)
                unused_count += len(grants)
        for request in requests:
            yield request.identifier, (latest, choice)
        if grants:
            latest = grants[0] if len(grants) == 1 else None


def expected(rows, request, kind):
    """Reference reconstructed from a document, including ambiguous-second checks."""
    at = second(request)
    history = [r for r in rows if second(r) <= at]
    submit = max((second(r) for r in history
                  if r.activity == kind + ' SUBMITTED by EMPLOYEE'), default=None)
    if submit is None or submit >= at:
        return None
    after = [r for r in history if submit <= second(r)]
    if any(r.activity.startswith(kind + ' REJECTED by ') for r in after):
        return None
    grants = [r for r in after if final(r, kind)]
    if len(grants) != 1 or not submit < second(grants[0]) < at:
        return None
    return grants[0].identifier


def outcome(ref, value):
    if ref is None:
        return 'unknown'
    if value is None:
        return 'unresolved'
    return 'matched' if value == ref else 'wrong'


def tally(permits, documents):
    permit_ids, originals, predictions = set(), {}, {}
    for permit, rows in permits:
        check(permit and permit not in permit_ids, 'absent or duplicate permit')
        permit_ids.add(permit)
        for row in rows:
            check(row.identifier not in originals, 'duplicate event within permit projection')
            originals[row.identifier] = permit, row
        predictions.update(permit_choices(rows))

    refs, copies, counts = {}, {}, Counter()
    for name, kind in DOCUMENTS.items():
        for permit, rows in documents[name]:
            for row in rows:
                key = row.identifier
                if key in originals:
                    check(originals[key] == (permit, row), 'permit and document attributes disagree')
                    counts['verified_permit_event_copies'] += 1
                if key in copies:
                    check(copies[key] == (permit, row), 'document attributes disagree')
                    counts['verified_document_duplicates'] += 1
                copies[key] = permit, row
                if row.activity != REQUEST:
                    continue
                if key not in predictions:
                    counts['document_requests_outside_permits'] += 1
                    continue
                check(key not in refs, 'multiple document matches for a payment request')
                refs[key] = name, expected(rows, row, kind)
    check(refs.keys() == predictions.keys() and refs, 'unmatched permit request')
    scores = {group: {model: dict.fromkeys(OUTCOMES, 0) for model in ('latest', 'pool')}
              for group in ('all', *DOCUMENTS)}
    for token, (name, ref) in refs.items():
        for model, guess in zip(('latest', 'pool'), predictions[token], strict=True):
            label = outcome(ref, guess)
            scores['all'][model][label] += 1
            scores[name][model][label] += 1
    counts.update(permits=len(permit_ids), permit_events=len(originals),
                  payment_requests=len(predictions), document_matches=len(refs),
                  known_references=sum(ref is not None for _, ref in refs.values()))
    return {'summary': dict(counts), 'counts': scores}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    folder = parser.parse_args().directory
    data = tally(read_traces(folder/'PermitLog.gz', 'id'),
                 {name: read_traces(folder/(name+'.gz'), 'Permit id') for name in DOCUMENTS})
    print(json.dumps(data, sort_keys=True))
