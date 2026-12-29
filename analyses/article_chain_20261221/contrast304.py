"""Exploratory negative control for a different signal, after seeing labels."""
from collections import Counter
import json
from pathlib import Path
import sys
from archive304 import HERE, selected, digest, history, release, write, require
from repeat304 import samples
from predict304 import info


def main(cache):
    summaries = {}
    for key, group, seal in [('event', selected(cache)[:34], 'forecasts304'),
                             ('sound', samples(cache), 'forecasts304c'),
                             ('other', samples(cache, paired=True), 'transfer304')]:
        frozen = json.loads((HERE/(seal+'.json')).read_text('utf8'))['forecasts']
        cases = []
        for row, record in zip(group, frozen[:len(group)], strict=True):
            if row[0] < '2024-03-30':
                continue
            prev = history(cache, row)
            if prev is None and key == 'event':
                prev = release(cache, row)
            job, _, data = prev
            prior = record['prior']
            require((record['accepted'], record['name'], record['version']) == row[:3])
            require(digest(data) == prior.get('sha256', prior.get('list_sha256')))
            version = info(data, job)['liblzma5']
            flagged = version in ('5.6.0-0.1', '5.6.0-0.2')
            expected = row[3] == 'xz'
            cases.append(dict(notice=record['notice'], prior=prior['job'], version=version,
                              flagged=flagged, xz=expected, day=row[0][:10]))
        days = {c['day'] for c in cases}
        hits = sum(c['xz'] == c['flagged'] for c in cases)
        calendar = sum(max(Counter(c['xz'] for c in cases if c['day'] == day).values())
                       for day in days)
        summaries[key] = dict(cases=cases, hits=hits, calendar_ceiling=calendar)
        print(key, hits, calendar, len(cases))
    write('contrast304.json', summaries)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
