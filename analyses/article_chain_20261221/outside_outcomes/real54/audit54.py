"""Public observations, not a phase-labelled sample or an in-service timer."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import unescape
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
SOURCES = {
    'preliminary': 'https://blog.railway.com/p/preliminary-report-october-security-incident',
    'final': 'https://blog.railway.com/p/incident-report-october-security-incident',
    'customer': 'https://sethapp.instatus.com/cmviy3srz000h07qivr082csc',
}
FIELDS = {
    'preliminary': [
        ('first_alert', 'Monitoring systems triggered', 20, 1),
        ('database_evidence', 'identified database evidence', 21, 2),
    ],
    'final': [
        ('alert', 'An alert on multiple', 20, 1),
        ('build_history', 'stored histories of 353', 20, 2),
        ('read', 'the database that stores envelope-encrypted', 21, 2),
        ('processing', 'key management service and decrypt', 21, 4),
        ('shutdown', 'we disabled all active cloud', 21, 2),
        ('correction', 'per-environment keys began', 21, 3),
        ('restoration', 'We began to restore builds', 22, 4),
    ],
    'customer': [
        ('notification', 'notice reached us', 22, 1),
        ('outage_estimate', 'unavailable from about', 22, 3),
    ],
}
UTC = timezone.utc
CEST = timezone(timedelta(hours=2))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def iso(t):
    return t.astimezone(UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def stamp(row):
    return sha256(row.encode('utf-8')).hexdigest()


def extract(name, page):
    """Keep only UTC anchors and hashes of the normalized, relevant paragraphs."""
    tags = re.findall(r'<(?:p|tr|li)(?:\s[^>]+)?>.*?</(?:p|tr|li)>', page, re.S)
    rows = [' '.join(unescape(re.sub(r'<[^>]+>', ' ', tag)).split()) for tag in tags]
    out, evidence = {}, {}
    for key, anchor, day, n in FIELDS[name]:
        row, = [r for r in rows if anchor in r]
        event = row.split('During the incident,')[0] if key == 'build_history' else row
        times = re.findall(r'\b(\d{1,2}):(\d\d)\b', event)
        check(len(times) == n, 'time cardinality ' + key)
        if name == 'customer':
            check('CEST' in row and 'Railway' in row, 'customer context')
            zone = CEST
        else:
            if key != 'shutdown':  # date carried from the previous sentence
                check('October ' + str(day) in row, 'provider day ' + key)
            zone = UTC
        out[key] = [iso(datetime(2026, 10, day, int(h), int(m), tzinfo=zone))
                    for h, m in times]
        evidence[key] = stamp(row)
    if name == 'customer':
        marks = re.findall(r'<time dateTime="([^"]+)"', page)
        check(len(marks) == 4, 'customer event count')
        for mark, key, phrase in zip(marks, ['closure', 'review', 'up', 'down'],
                                     ['completed the review', 'Postmortem: backend',
                                      'resumed reporting', 'scheduled check-in'], strict=True):
            tag, = [tag for tag in tags if mark in tag]
            check(phrase in tag, 'customer event identity')
            out[key] = [iso(parse(mark))]
            evidence[key] = stamp(' '.join(unescape(re.sub(r'<[^>]+>', ' ', tag)).split()))
    return dict(url=SOURCES[name], stamps=out, paragraphs=evidence)


def parse(s):
    check(s.endswith('Z'), 'UTC required')
    d = datetime.fromisoformat(s)
    check(iso(d) == s, 'millisecond resolution')
    return d


def fetch():
    result = {}
    for name, url in SOURCES.items():
        with urlopen(url, timeout=20) as response:
            check(response.geturl() == url and response.status == 200, 'source changed')
            result[name] = extract(name, response.read().decode('utf-8'))
    return result


def ms(d):
    return d // timedelta(milliseconds=1)


def minutes(d):
    result, remainder = divmod(d, timedelta(minutes=1))
    check(not remainder, 'fraction of a minute')
    return result


def audit(data):
    check(data.keys() == SOURCES.keys(), 'source roster')
    records = {}
    for name, doc in data.items():
        check(doc['url'] == SOURCES[name] and doc['stamps'].keys() == doc['paragraphs'].keys(),
              'source binding')
        for field, values in doc['stamps'].items():
            check(field not in records, 'ambiguous field')
            records[field] = tuple(parse(s) for s in values)
    alert, = records['alert']
    check(records['first_alert'] == (alert,), 'different alert')
    lo, hi = records['build_history']
    start, end = records['read']
    first, first_end, second, second_end = records['processing']
    halt, builds = records['shutdown']
    revised, former, correction_end = records['correction']
    identified, until = records['database_evidence']
    note, = records['notification']
    approximate, repeat, estimated_up = records['outage_estimate']
    down, up, review, close = [records[k][0] for k in ('down', 'up', 'review', 'closure')]
    check(lo < alert < hi < start < end and start < first < first_end < second < second_end,
          'incident ordering')
    check(revised == first and correction_end == halt and halt < builds and identified < until,
          'distinct clocks in narrative')
    check(approximate == repeat and note < approximate < estimated_up and
          note < down < up < review < close, 'customer ordering')
    resume = records['restoration']
    check(len(resume) == 4 and tuple(sorted(resume)) == resume, 'restoration tiers')
    overlap = max(timedelta(0), min(end, first_end) - max(start, first))
    return dict(
        provider_minutes=dict(
            first_alert_after_history_start=minutes(alert-lo),
            history_end_after_first_alert=minutes(hi-alert),
            read_window=minutes(end-start),
            first_processing_window=minutes(first_end-first),
            overlap=minutes(overlap),
            second_processing_window=minutes(second_end-second),
            correction_to_start=minutes(former-revised),
            end_discrepancy=minutes(second_end-correction_end),
            evidence_window_after_read_end=[minutes(t-end) for t in (identified, until)],
            evidence_window_after_last_processing_end=[minutes(t-second_end)
                                                       for t in (identified, until)]),
        customer_ms=dict(automatic_monitor=ms(up-down), incident_card=ms(close-down),
                         review_after_recovery=ms(review-up),
                         closure_after_recovery=ms(close-up),
                         recovery_minus_restoration_by_tier=[ms(up-t) for t in resume]),
        customer_role_in_attack=None, customer_compromise_confirmed=None,
        autonomous_task_ids=0, matched_labels=0, score=None)


def main():
    check(sys.argv[1:] in ([], ['--verify-source']), 'arguments')
    raw = (HERE/'anchors.json').read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest() == 'a5985a1130803bdb180b23279ce2ffd767257e4376408e50cda5bcbe7374a7f8',
          'changed evidence')
    data = json.loads(raw)
    if sys.argv[1:]:
        check(data == fetch(), 'changed source or extraction')
    result = audit(data)
    check(result == json.loads((HERE/'result.json').read_bytes()), 'changed calculation')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
