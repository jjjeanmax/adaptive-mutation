"""Observe compiler versions in received documentation. Python 3.11+, standard library."""
from datetime import datetime, timezone
from functools import cache
import json
from pathlib import Path
import re
import sys
import time
import tomllib
from urllib.request import urlopen

DOC = 'https://docs.rs/'
RUST = 'https://static.rust-lang.org/dist/'
SAMPLE = {'serde':'1.0.228','serde_core':'1.0.228','serde_derive':'1.0.228',
          'serde_json':'1.0.145','itoa':'1.0.15','ryu':'1.0.20'}
OUT = Path(__file__).with_suffix('.json')


def require(ok):
    if not ok:
        raise ValueError('check public metadata and sampled version')


def receive(url,limit):
    with urlopen(url,timeout=25) as response:
        require(response.geturl()==url)
        return response.read(limit)


@cache
def manifest(day):
    raw = receive(RUST+day+'/channel-rust-nightly.toml',2200000)
    data = tomllib.loads(raw.decode())
    require(str(data['date'])==day)
    return data['pkg']['rustc']['version']


def history(name,version):
    page = receive(f'{DOC}crate/{name}/{version}/builds',180000).decode()
    pattern = (rf'href="/crate/{name}/{re.escape(version)}/builds/(\d+)" '
               r'class="release" title="([^"]*)"')
    rows = []
    for line in page.split('</li>'):
        match = re.search(pattern,line)
        if not match:
            continue
        compiler = re.search(r'title="rustc ([^"]+)"',line)[1]
        date = re.search(r' date">([^<]+)<',line)[1]
        day = datetime.strptime(date,'%b %d, %Y').date().isoformat()
        rows.append(dict(job=int(match[1]),day=day,compiler=compiler,
                         completed=match[2]=='All builds succeeded'))
    require(len(rows)>=2 and len(rows)==page.count(f'/crate/{name}/{version}/builds/'))
    return sorted(rows,key=lambda x:(x['day'],x['job']))


def decide(jobs,tool):
    possible = [j['job'] for j in jobs if j['completed'] and j['compiler']==tool]
    return possible[0] if len(possible)==1 else None


def collect():
    tasks = {n:history(n,v) for n,v in SAMPLE.items()}
    tools = {r[-1]['day']:manifest(r[-1]['day']) for r in tasks.values()}
    observations = []
    for n,v in SAMPLE.items():
        started = time.perf_counter_ns()
        doc = receive(f'{DOC}{n}/{v}/{n}/',24000).decode(errors='ignore')
        arrived = time.perf_counter_ns()
        require(f'data-current-crate="{n}"' in doc and f'class="title">{n}-{v}</span>' in doc)
        tool = re.search(r'data-rustdoc-version="([^"]+)"',doc)[1]
        answer = decide(tasks[n],tool)
        finished = time.perf_counter_ns()
        observations.append(dict(package=n,version=v,generator=tool,job=answer,
                                 measured_utc=datetime.now(timezone.utc).isoformat(),
                                 read_ns=arrived-started,parse_and_match_ns=finished-arrived))
    return dict(tasks=tasks,manifests=tools,observations=observations)


def verify(d):
    require([o['package'] for o in d['observations']]==list(SAMPLE))
    count=earlier=hidden=wrong=aligned=0
    for o in d['observations']:
        n=o['package']
        rows=d['tasks'][n]
        tool=o['generator']
        require(o['version']==SAMPLE[n] and len(rows)>=2)
        require(len({x['job'] for x in rows})==len(rows))
        require(all(j['day']<o['measured_utc'][:10] for j in rows))
        require(o['read_ns']>0 and o['parse_and_match_ns']>0)
        job=decide(rows,tool)
        require(o['job']==job and decide(list(reversed(rows)),tool)==job)
        missing=decide(rows[:-1],tool)
        count+=job is not None
        aligned+=tool==d['manifests'][rows[-1]['day']]
        hidden+=missing is None
        wrong+=missing is not None and missing!=job
        earlier+=sum(j['compiler']!=tool and j['completed'] for j in rows[:-1])
        print(n,len(rows),job,missing,round(o['read_ns']/1e6,3),round(o['parse_and_match_ns']/1e6,3))
    print('unique, manifest aligned, earlier other, withheld unknown, changed:',
          count,aligned,earlier,hidden,wrong)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--live']))
    verify(collect() if sys.argv[1:] else json.loads(OUT.read_bytes()))
