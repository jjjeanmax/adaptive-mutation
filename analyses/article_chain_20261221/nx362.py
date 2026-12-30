"""Cross-check a pre-existing observer with an independently documented use.

No extension, build output, package or release body is saved. The optional
--refresh command reads public release metadata and prints a small projection.
"""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError

HERE = Path(__file__).absolute().parent
PROJECT = '@tanstack/zod-adapter'
VERSION = '1.166.15'
INSTALL = '2026-05-11T20:43:01Z'  # Start at Nx, not exact time of resolution.
PREVIOUS = '518b03fb559683b6f4a2a9ea4bc460162f7b0f527343a83f5c0d40a04caa15f7'
VERSIONS = ('18.94.0','18.95.0','18.100.0','18.100.5')
SNAPSHOT = 'nx362meta.json'


def pinned(path, expected):
    raw = (HERE / path).read_bytes().replace(b'\r\n',b'\n')
    if sha256(raw).hexdigest() != expected:
        raise ValueError('changed publication history or estimates')
    return json.loads(raw)


def ms(when):
    dt = datetime.fromisoformat(when)
    assert dt.tzinfo is not None
    return round(dt.timestamp()*1000)


def joined():
    estimates = pinned('forecasts296c.json',PREVIOUS)
    data = pinned('pairs296.json',estimates['pins']['pairs296.json'])
    events = sorted((ms(r['at']), name, r['version']) for name, rows in data.items() for r in rows)
    assert len(set((n,v) for _,n,v in events)) == len(events) == 168
    candidates = [(i,v) for i,(t,n,v) in enumerate(events) if n==PROJECT and t < ms(INSTALL)]
    index, = [i for i,v in candidates if v==VERSION]
    assert len(candidates)==3
    report = {}
    for mode, rows in estimates['rows'].items():
        assert len(rows)==len(events)
        values = [rows[i][:2] for i,v in candidates]
        def unanimous(column):
            return column[0] if len(set(column))==1 else 'unknown'
        report[mode] = dict(by_version=rows[index][:2],
                            without_version=[unanimous(group) for group in zip(*values)])
    return dict(published_before_start_ms=ms(INSTALL)-events[index][0],
        public_issue_before_start_ms=ms(INSTALL)-ms('2026-05-11T19:46:46Z'),
        candidates={v:estimates['rows']['0/0'][i][:2] for i,v in candidates},
        modes=report)


def fetch(url):
    try:
        with urlopen(Request(url,headers={'User-Agent':'Lab02 public metadata'}),timeout=15) as r:
            if r.status!=200 or r.geturl()!=url:
                raise ValueError('unexpected response')
            return json.load(r)
    except HTTPError as e:
        if e.code!=404:
            raise
        return None


def metadata():
    meta = {}
    for version in VERSIONS:
        tag = 'vscode-v'+version
        rel = fetch('https://api.github.com/repos/nrwl/nx-console/releases/tags/'+tag)
        reg = fetch('https://open-vsx.org/api/nrwl/angular-console/'+version)
        row = dict(github=None,registry=None)
        if rel is not None:
            assert rel['tag_name']==tag and not rel['draft'] and not rel['prerelease']
            row['github'] = max((rel['created_at'],rel['published_at']),key=ms)
        if reg is not None:
            assert (reg['version'],reg['namespace'],reg['name'])==(version,'nrwl','angular-console')
            row['registry'] = reg['timestamp']
        meta[version] = row
    return meta


def lead_times(meta):
    assert set(meta)==set(VERSIONS)
    result = {}
    for version in VERSIONS:
        r = meta[version]
        # Missing timestamps remain missing. Do not assign retrospective availability.
        if r['registry'] and r['github']:
            gap = ms(r['registry'])-ms(r['github'])
            result[version] = dict(margin_ms=gap,
                strictly_prior_at_lag_s=[lag for lag in (0,1,5,30,60,600,900) if gap > 1000*lag])
        else:
            result[version] = None
    return result


if __name__ == '__main__':
    if sys.argv[1:]==['--refresh']:
        print(json.dumps(metadata()))
    else:
        assert sys.argv[1:]==[]
        print(json.dumps(dict(downstream=joined(),registry=lead_times(
            json.loads((HERE/SNAPSHOT).read_text('utf8'))))))
