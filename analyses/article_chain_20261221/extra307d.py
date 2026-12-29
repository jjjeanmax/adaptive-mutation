"""Descriptive post-collection checks. No change to weights, decisions or plan."""
from collections import Counter, defaultdict
from statistics import median
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real307d as d

RAW = 'ddcaf20e8973d29b141c19b9a46a1efb145a30ace3337a39885f3f978369abf9'


def describe(data):
    confidence = defaultdict(list)
    aging, stricter = Counter(), Counter()
    for run, (groups, _, _) in zip(data['runs'], d.design(), strict=True):
        for event in run['server']:
            slot = event['channel']
            g = groups[slot]
            if event['tick'] < 0:
                continue
            snap = run['ticks'][event['tick']]
            cut = snap['cut']
            scores = snap['scores']
            available = [e['returned'] for e in run['logs'][slot] if e['returned']+d.DELAY < cut]
            expired = (available and available[-1] > cut-d.DUE
                       and event['began'] >= available[-1]+d.DUE)
            if expired:
                aging[g] += 1
            indexes = (slot, 2+slot, 4+2*slot)
            for name, ix, code in zip(d.NAMES, indexes, event['choices'], strict=True):
                if 1 <= code <= 5:
                    confidence[name].append(scores[ix])
                if expired:
                    stricter[name, g, code] += 1
    print('Visible returns expired by handler entry:', aging, stricter)
    for name in d.NAMES:
        values = confidence[name]
        d.check(len(values) == data['summary']['scores'][name+'/all'].get('wrong', 0))
        print(name, 'wrong, min, median, max, at least 9900 per 10000:',
              len(values), min(values), median(values), max(values), sum(z >= 9900 for z in values))


if __name__ == '__main__':
    raw = d.OUT.read_bytes().replace(b'\r\n', b'\n')
    d.check(d.digest(raw) == RAW)
    data = json.loads(raw)
    d.check(data['summary'] == d.verify(data, d.c.load()))
    describe(data)
