"""Audit disclosure timing. Only --online reads public operator and platform sources."""
import argparse
from datetime import datetime
from hashlib import sha256
from html import unescape
import json
from pathlib import Path
import re
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
ISSUE = 'https://api.github.com/repos/BerriAI/litellm/issues/47826'
LITE = 'https://docs.litellm.ai/blog/security-incident-oct-21-2026-attack-chain'
CSIRT = 'https://csirt.divd.nl/cases/DIVD-2026-00014/'
REPORT = 'https://www.divd.nl/documents/DIVD-2026-00014-forensics-report.pdf'
REPORT_HASH = '4414ba07e2dbaa1e4caf51f7407f109ca7b711c1385b8fb6fa307bc9f88504e9'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def read(url):
    with urlopen(url, timeout=60) as response:
        check(response.status == 200 and response.geturl() == url, 'changed public source')
        return response.read()


def table(url):
    html = read(url).decode('utf-8')
    for row in re.findall(r'<tr\b[^>]*>.*?</tr>', html, re.I | re.S):
        cells = re.findall(r'<td\b[^>]*>(.*?)</td>', row, re.I | re.S)
        if cells:
            yield [' '.join(unescape(re.sub('<[^>]*>', ' ', c)).split()) for c in cells]


def title_info(title):
    return [sha256(title.encode()).hexdigest(), 'PyPI removed' in title,
            'Docker latest/main-stable removed' in title]


def github():
    issue = json.loads(read(ISSUE))
    check(issue['number'] == 47826, 'wrong issue')
    events = []
    for page in (1, 2):
        chunk = json.loads(read(f'{ISSUE}/events?per_page=100&page={page}'))
        check(len(chunk) == (100 if page == 1 else 18), 'changed snapshot size')
        events += chunk
    check(len({x['id'] for x in events}) == 118, 'duplicate event')
    edits = [[e['id'], e['created_at'], title_info(e['rename']['from']),
              title_info(e['rename']['to'])] for e in events if e['event'] == 'renamed']
    return dict(created=issue['created_at'], final=title_info(issue['title']), edits=edits)


def fetch():
    rows = list(table(LITE))
    dates = {}
    for key, text in [('approval', 'Production environment gate approved'),
                      ('upload', 'Seven litellm==1.107.0 wheels'),
                      ('image', 'Docker Hub and GHCR images'), ('notice', 'issue #47826')]:
        stamp, = [r[0] for r in rows if text in r[-1]]
        check(stamp.startswith('Oct 21, '), 'unexpected day')
        dates[key] = ['2026-10-21T' + h + 'Z' for h in stamp[8:].split(' to ')]
    metrics = dict((r[0], r[1]) for r in table(CSIRT))
    # Merlon report, PDF pages 12, 16, 21, 94, 95, 69 and 70 (one-based).
    raw = read(REPORT)
    check(sha256(raw).hexdigest() == REPORT_HASH, 'different report revision')
    import pymupdf
    with pymupdf.open(stream=raw, filetype='pdf') as pdf:
        def times(page):
            text = ' '.join(pdf[page-1].get_text().split())
            return re.findall(r'\b(\d\d:\d\d:\d\d) UTC', text)
        probe, breach, alert = times(12)
        check(times(16)[:3] == ['18:53:50', breach, '18:53:50'], 'session timeline')
        use = times(16)[3]
        probe2, privilege, alert2 = times(21)[:3]
        check((probe2, alert2) == (probe, alert), 'summary disagreement')
        def span(page):
            first, last = times(page)
            return ['2026-09-21T' + first + 'Z', '2026-09-22T' + last + 'Z']
        texts = pdf[68].get_text() + pdf[69].get_text()
        rows = re.findall(r'2026-09-2[12]T\d\d:\d\d:\d\d(?=\.000Z)', texts)
        divd = dict(api=span(94), sql=span(95), selected=[x+'Z' for x in rows],
                    marks=['2026-09-21T'+h+'Z' for h in (probe, use, breach, alert, privilege)],
                    crosscheck=[metrics[k] for k in ('Time between first probe and first breach',
                                'Mean Time to Detect (MTTD)', 'Time from first breach to root',
                                'Probe to root')])
    return dict(operator=dates, github=github(), divd=divd)


def utc(s):
    t = datetime.fromisoformat(s)
    check(t.strftime('%Y-%m-%dT%H:%M:%SZ') == s, 'UTC seconds required')
    return t


def seconds(a, b):
    check(a <= b, 'reversed interval')
    return int((b - a).total_seconds())


def visible_title(history, cutoff):
    """Upper bound under instant publication. No claim of delivery to a consumer."""
    latest = None
    for recorded, value in history:
        if recorded < cutoff:
            latest = value
    return latest


def audit(data):
    g = data['github']
    first, second = g['edits']
    check([first[0], second[0]] == [33849473128, 33864866941], 'unknown edit')
    check(first[3] == second[2] and second[3] == g['final'], 'broken title chain')
    versions = [first[2], second[2], g['final']]
    check([v[1:] for v in versions] == [[False, False], [True, False], [True, True]],
          'unexpected title markers')
    d = data['operator']
    approval, = map(utc, d['approval'])
    begin, end = map(utc, d['upload'])
    image, = map(utc, d['image'])
    notice, = map(utc, d['notice'])
    a, b = utc(first[1]), utc(second[1])
    check(approval < begin < end < image < notice == utc(g['created']) < a < b, 'chronology')
    history = list(zip([notice, a, b], versions, strict=True))
    prefixes = [visible_title(history, t) for t in (begin, notice, a, b)]
    check(prefixes == [None, None, versions[0], versions[1]], 'future title leaked')
    x = data['divd']
    p, use, breach, alert, privilege = map(utc, x['marks'])
    check(p < use < breach < alert < privilege, 'forensic chronology')
    deltas = [seconds(p, breach), seconds(breach, alert),
              seconds(breach, privilege), seconds(p, privilege)]
    check(x['crosscheck'] == [f'{s//3600:02}:{s//60%60:02}:{s%60:02}' for s in deltas],
          'CSIRT duration mismatch')
    api, sql = [list(map(utc, x[k])) for k in ('api', 'sql')]
    check(use < api[0] < breach < alert < sql[0] < api[1] < sql[1], 'envelope order')
    selected = list(map(utc, x['selected']))
    check(len(selected) == 27 and selected == sorted(set(selected)), 'table 15 coverage')
    counts = [sum(sum(lo <= t <= hi for lo, hi in (api, sql)) == n for t in selected)
              for n in range(3)]
    return dict(litellm=dict(gate_to_first_upload_s=seconds(approval, begin),
                             first_upload_to_issue_s=seconds(begin, notice),
                             last_upload_to_issue_s=seconds(end, notice),
                             image_to_issue_s=seconds(image, notice),
                             early_by_s_if_backdated=[seconds(notice, t) for t in (a, b)]),
                divd=dict(matched_durations=len(deltas), breach_to_alert_s=deltas[1],
                          alert_to_privilege_s=seconds(alert, privilege),
                          search_span_overlap_s=seconds(sql[0], api[1]),
                          selected_in_zero_one_two_spans=counts))


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--online', action='store_true')
    record = json.loads((HERE/'anchors.json').read_bytes())
    if args.parse_args().online:
        check(fetch() == record, 'source changed, inspect before reuse')
    out = audit(record)
    check(out == json.loads((HERE/'result.json').read_bytes()), 'offline mismatch')
    print(json.dumps(out, indent=2))
