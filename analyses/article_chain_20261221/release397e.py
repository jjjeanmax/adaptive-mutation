"""Historical metadata only. No package contents, identifiers of people or credentials."""
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import re
import sys
import urllib.parse
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from release397d import fetch, TIMES, DELAYS

PACKAGE = 'https://registry.npmjs.org/@bitwarden%2fcli'
DEPS = 'https://api.deps.dev/v3/systems/npm/packages/%40bitwarden%2Fcli'
QUERY = """SELECT toString(event_type) AS kind, created_at,
     if(event_type='ReleaseEvent',release_tag_name,ref) AS tag
FROM github_events
WHERE repo_name='bitwarden/clients'
  AND created_at >= '2025-12-31 00:00:00' AND created_at < '2026-12-31 00:00:00'
  AND (event_type='ReleaseEvent'
       OR (event_type IN ('CreateEvent','DeleteEvent') AND ref_type='tag' AND startsWith(ref,'cli-v')))
ORDER BY created_at,kind,tag LIMIT 2000 FORMAT JSON"""
CH = 'https://play.clickhouse.com/?user=play&query=' + urllib.parse.quote(QUERY)
def check(test):
    if not test:
        raise ValueError('incomplete or inconsistent event cohort')


def utc(text):
    t = datetime.fromisoformat(text)
    if t.tzinfo is None:
        return t.replace(tzinfo=timezone.utc)
    check(t.utcoffset()==timedelta())
    return t


def load():
    status, package = fetch(PACKAGE)
    check(status==200 and package['name']=='@bitwarden/cli')
    times = {v:t for v,t in package['time'].items() if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',v)
             and '2026-01-01'<=t<'2026-12-31'}
    check(all(times[v]==s for v,s in TIMES.items()) and len(times)==18)
    status, other = fetch(DEPS)
    external = {}
    if status==200:
        for record in other['versions']:
            key = record['versionKey']
            check(key['name']=='@bitwarden/cli')
            if key['version'] in times and record.get('publishedAt'):
                external[key['version']] = record['publishedAt']
    http, data = fetch(CH)
    check(http==200 and 0<data['rows']==len(data['data'])<2000)
    events = []
    for r in data['data']:
        name = r['tag']
        if name.startswith('cli-v'):
            # Preserve correspondence only to the 18 known versions and other CLI tags.
            target = name[5:] if name[5:] in times else 'other_cli'
        else:
            target = 'other_project_release' if name else 'untagged_release'
        events.append([r['kind'],r['created_at'],target])
    return dict(times=times, aggregate_status=status, external=external, events=events)


def score(cohort):
    times, other = cohort['times'],cohort['external']
    check(len(times)==18 and all(times[k]==v for k,v in TIMES.items()))
    events = [(event,utc(t),tag) for event,t,tag in cohort['events']]
    postings = [(t,tag) for event,t,tag in events if event=='ReleaseEvent']
    earlier = json.loads((HERE/'results397d.json').read_text('utf8'))
    def trial(version, edge):
        lines = [(kind,t) for kind,t,v in events if v==version]
        create = sorted(t for kind,t in lines if kind=='CreateEvent')
        release = sorted(t for kind,t in lines if kind=='ReleaseEvent')
        deletions = sorted(t for kind,t in lines if kind=='DeleteEvent')
        def lead(t):
            return (edge-t)//timedelta(milliseconds=1)
        def known(t,delay):
            return t+timedelta(seconds=delay+1)<edge
        def at(delay):
            related = [tag for t,tag in postings if edge-t<timedelta(days=1)
                       and known(t,delay) and tag!='untagged_release']
            # No tie-breaking in favor of a live tag on same-second deletions.
            active = any(known(t,delay) and not any(t<=d<edge for d in deletions)
                         for t in create)
            matching = any(known(t,delay) for t in release)
            return dict(tag=active, release=matching, both=active and matching,
                        any24=bool(related),
                        other_cli24=any(tag not in (version,'other_project_release') for tag in related))
        return dict(create_ms=list(map(lead,create)), release_ms=list(map(lead,release)),
                    removal_ms=list(map(lead,deletions)),
                    signal={str(delay):at(delay) for delay in DELAYS})
    detail = {}
    builds = {}
    by = {}
    discrepancies = []
    for v,t in times.items():
        end = utc(t)
        if v in other and abs(end-utc(other[v])) >= timedelta(seconds=1):
            discrepancies.append(v)
        detail[v]=trial(v,end)
        evidence=earlier['observations'].get(v,{}).get('integrated',[])
        if evidence:
            builds[v]=trial(v,utc(min(evidence)))
    for group,versions in [('reference',['2026.3.0','2026.4.1']),('affected',['2026.4.0']),
                           ('other',[v for v in times if v not in TIMES]),('all',list(times))]:
        for d in DELAYS:
            s = Counter()
            for v in versions:
                s.update(detail[v]['signal'][str(d)])
            by[f'{group}/{d}'] = dict(n=len(versions), **s)
    return dict(versions=detail, summary=by, build_edges=builds, other_available=len(other),
                discrepancies=discrepancies, kinds=dict(Counter(k for k,_,_ in events)))


if __name__ == '__main__':
    dest = HERE/'results397e.json'
    if sys.argv[1:]==['--fetch']:
        if dest.exists():
            raise FileExistsError(dest)
        cohort=load()
        result=score(cohort)
        with dest.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(inputs=cohort, results=result),f,sort_keys=True,indent=1)
            f.write('\n')
    elif not sys.argv[1:]:
        data=json.loads(dest.read_text('utf8'))
        result=score(data['inputs'])
        check(result==data['results'])
    else:
        raise ValueError('command')
    print(result['kinds'],result['other_available'],result['discrepancies'])
    print({k:v for k,v in result['summary'].items() if k.startswith('all/')})
