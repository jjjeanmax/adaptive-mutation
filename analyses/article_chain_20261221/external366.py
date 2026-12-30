"""Audit only structured GitHub, PyPI and transparency log metadata for two releases."""
from datetime import datetime
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from external306 import get, only, require, FMT
from external351 import check, jobs, provenance, REPO


def interval(when, start):
    return int((datetime.strptime(when,FMT)-datetime.strptime(start,FMT)).total_seconds())


def project():
    previous = json.loads((HERE/'external351.json').read_bytes())
    check(previous)
    zotero = json.loads((HERE/'external306.json').read_bytes())
    pairs = {}
    for version in ('0.18.0','0.18.1'):
        rec = zotero['rows'][version]
        target = rec['attempts'][0]
        pr = rec['request']
        start = target['publish']['step']['started_at']
        valid = bool(pr['merged_at'] and pr['merged_at'] < start and
                     pr['merge_commit_sha']==target['head_sha'])
        require(valid==zotero['results'][version]['merged_before'])
        pairs['zotero/'+version] = dict(start=start, linked_exact_prior=valid)
    for index in (0,2):
        baseline = previous['records'][index]
        run = baseline['run']
        job = only(r for r in jobs(run) if r['name']=='upload_pypi')
        start = only(k for k in job['steps'] if k['number']==3)['started_at']
        require(job['created_at']==baseline['queued']<start==baseline['start'])
        require(job['run_id']==run and job['run_attempt']==1)
        revision = job['head_sha']
        links = get(f'https://api.github.com/repos/{REPO}/commits/{revision}/pulls')
        require(isinstance(links,list) and len(links)<30)
        events = []
        for pr in links:
            require(pr['base']['repo']['full_name']==REPO)
            events.append(dict(number=pr['number'],created_after_start=interval(pr['created_at'],start),
                merged_after_start=interval(pr['merged_at'],start) if pr['merged_at'] else None,
                matches_revision=pr['merge_commit_sha']==revision))
        prior = any(e['matches_revision'] and e['merged_after_start'] is not None
                    and e['merged_after_start'] < 0 for e in events)
        version = baseline['version_candidate']
        # Only the validation stage may see post-publication provenance metadata.
        for filename, ref in baseline['provenance'].items():
            live = provenance(version,filename)
            require(live is not None and live.pop('sha')==revision and live==ref)
        pairs['pyxcp/'+version] = dict(start=start, run=run, revision=revision,
            linked_exact_prior=prior, linked=events, validated=len(baseline['provenance']))
    return pairs


if __name__ == '__main__':
    data = project()
    path = HERE/'external366.json'
    if path.exists():
        require(json.loads(path.read_bytes())==data)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    print({k:v['linked_exact_prior'] for k,v in data.items()})
