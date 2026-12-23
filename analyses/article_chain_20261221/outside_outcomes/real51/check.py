"""Recount aggregate chart bins from a service owner's public incident report.

Default is offline. --source fetches only the published report and compares
pinned fragments with the local transcription. No platform events are queried.
"""
from datetime import datetime
from fractions import Fraction
from hashlib import sha256
import html
import json
from pathlib import Path
import re
import sys
import urllib.request


ROOT = Path(__file__).resolve().parent
URL = 'https://traccia.ai/blog/artex-probe-incident-report/'
FRAGMENTS = (
    '4d54b104ca007286ae8d640861ecf286ff7d3543962a8b9df025d68a7c809d17',
    'afbc7835d9b017aef08b7bde32215d457303a60f3654b515d96e6f44e9a9d92c',
    'db9c64aafabaac109038fc6c2027069dd5d838ffd1d71b9f9ecd0b3c331f2f4c',
    'f3c7a86dce3883348bc8e9e5cd3c454b1b6518c83b431d3ba90cf72484b565c2',
)


def check(valid, field):
    if not valid:
        raise ValueError(field)


def minutes(s):
    t = datetime.strptime(s, '%H:%M')
    return t.hour * 60 + t.minute


def bounds(rows, step, cutoff):
    """Intervals are [clock label, label + step), cutoff itself excluded."""
    low, high = [0, 0], [0, 0]
    for label, x, y in rows:
        t = minutes(label)
        for i, count in enumerate([x, y]):
            check(type(count) is int and count >= 0, 'count')
            low[i] += count * (t + step <= minutes(cutoff))
            high[i] += count * (t < minutes(cutoff))
    return list(map(list, zip(low, high)))


def bars(fragment, step, colors):
    """Read counts from SVG vector units, not image pixels or OCR."""
    ticks = re.findall(r'<text class="c-axis" x="([\d.]+)" y="([\d.]+)"[^>]*>([^<>]+)</text>', fragment)
    xaxis = [(minutes(t), Fraction(x)) for x, _, t in ticks if ':' in t]
    yaxis = [(int(t), Fraction(y)) for _, y, t in ticks if t.isdecimal()]
    (t0, x0), (t1, x1) = xaxis[0], xaxis[-1]
    (v0, y0), (v1, y1) = yaxis[0], yaxis[-1]
    slope = (x1 - x0) / (t1 - t0)
    unit = (y0 - y1) / (v1 - v0)
    eps = Fraction(1, 10**8)
    check(unit > 0 and slope > 0 and v0 == 0, 'scale')
    check(all(abs(x - x0 - slope*(t-t0)) < eps for t, x in xaxis), 'time axis')
    check(all(y == y0 - v*unit for v, y in yaxis), 'value axis')
    rows = {}
    seen = set()
    for attrs in re.findall(r'<rect ([^>]+)>', fragment):
        rect = dict(re.findall(r'([\w-]+)="([^"]+)"', attrs))
        if rect['class'] == 'c-pause':
            continue
        i = colors.index(rect['class'])
        count = Fraction(rect['height']) / unit
        check(count.denominator == 1 and count > 0, 'nonintegral bar')
        x = Fraction(rect['x']) - 2  # equal inset at both ends of a bar
        check(abs(Fraction(rect['width']) + 4 - slope*step) < eps, 'bar width')
        k = (x-x0) / (slope*step)
        check(abs(k - round(k)) < eps and k >= 0, 'bin boundary')
        t = t0 + round(k)*step
        check((t, i) not in seen and t <= t1, 'duplicate or invalid bar')
        seen.add((t, i))
        rows.setdefault(t, [0, 0])[i] = int(count)
    return [[f'{t//60:02}:{t%60:02}', *values] for t, values in sorted(rows.items())]


def source():
    with urllib.request.urlopen(URL, timeout=30) as f:
        doc = f.read(2_000_000).decode()
    table = re.findall(r'<table.*?</table>', doc, re.S)[0]
    figures = re.findall(r'<figure.*?</figure>', doc, re.S)
    first, second, fourth = (figures[i] for i in (0, 1, 3))
    parts = (table, first, second, fourth)
    check(tuple(sha256(s.encode()).hexdigest() for s in parts) == FRAGMENTS, 'source revision')
    clocks = [re.sub('<[^>]*>', '', row) for row in re.findall(
        r'<td.*?>(.*?)</td>', table, re.S)[::2]]
    report = ' '.join(re.sub('<[^>]*>', ' ', html.unescape(fourth)).split())
    total = int(re.search(r'([\d,]+) requests', report)[1].replace(',', ''))
    groups = [int(x.replace(',', '')) for x in re.findall(r'([\d,]+) \( \d+ %\)', report)]
    return dict(first=clocks[0], alarms=clocks[2:4], pause=[clocks[11],clocks[14]],
                signups=bars(first, 15, ('c-acc','c-ref')),
                errors=bars(second, 5, ('c-bug','c-ref')),
                first_address=dict(total=total, response_groups=groups))


def recount(snapshot):
    origin = minutes(snapshot['first'])
    alarms = snapshot['alarms']
    start, end = map(minutes, snapshot['pause'])
    check(origin < minutes(alarms[0]) < minutes(alarms[1]) < start < end, 'order')
    requests = snapshot['first_address']
    check(len(requests['response_groups']) == 5 and
          sum(requests['response_groups']) == requests['total'] == 2246, 'address scope')
    result = dict(alarm_minutes=[minutes(t)-origin for t in alarms], pause_minutes=end-start)
    for name, step in (('signups', 15), ('errors', 5)):
        rows = snapshot[name]
        times = [minutes(row[0]) for row in rows]
        check(times == sorted(set(times)) and all(t % step == 0 for t in times), 'bins')
        result[name] = dict(totals=[sum(row[i] for row in rows) for i in (1, 2)],
                            before={t:bounds(rows, step, t) for t in alarms})
    return result


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--source']), 'arguments')
    saved = json.loads((ROOT/'bins.json').read_bytes())
    if sys.argv[1:]:
        check(source() == saved, 'transcription')
    print(json.dumps(recount(saved), indent=2))
