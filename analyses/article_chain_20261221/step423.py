"""Check public metadata only, without looking up network destinations."""
import html
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).parent
sys.path.insert(0,str(HERE/'outside_outcomes'/'backstage48'))
from source import metadata, observed, nanos, require

SITE = 'https://app.stepsecurity.io/github/block/elasticgraph/actions/runs/'
API = 'https://api.github.com/repos/block/elasticgraph/'
CASES = ((23775131074,69275205604,1100), (23775155550,69275283105,1099),
         (23776574145,69279695816,1101))


def review():
    note = json.loads(metadata(API+'issues/1103'))['body']
    ids = set((int(x),int(y)) for x,y in re.findall(
        re.escape(SITE)+r'(\d+)\?jobId=(\d+)',note))
    require(ids == {(x,y) for x,y,_ in CASES}, 'changed report')
    rows, labels = [], []
    for run,target,pr in CASES:
        page = metadata(SITE+str(run))
        jobs = observed(page)
        s = html.unescape(page).replace(chr(92)+'"', '"')
        info, = [json.JSONDecoder().raw_decode(s,m.end())[0] for m in
                 re.finditer(r'"runDetails":(?=\{)',s)]
        change = json.loads(metadata(API+'pulls/'+str(pr)))
        require(change['merge_commit_sha']==info['headSha'] and
                change['base']['ref']==info['headBranch'], 'mismatched revision')
        origin = nanos(info['startTime'])
        times = {k:[nanos(x['timestamp']) for x in v['steps']] for k,v in jobs.items()}
        begin = {k:nanos(v['startedAt']) for k,v in jobs.items()}
        require(len(jobs)==14 and all(v['conclusion']=='success' for v in jobs.values()),
                'changed jobs')
        for k,v in jobs.items():
            require(all(f'/{run}/job/{k}#step:' in x['stepUrl'] for x in v['steps']),
                    'wrong job key')
        names = [v['jobName'] for v in jobs.values()]
        labels.append(jobs[target]['jobName'])
        require(names.count(labels[-1])==1, 'nonunique label')
        data = dict(records=sum(map(len,times.values())),delay=(origin-nanos(change['merged_at']))//10**9)
        for reference,t in [('run',origin), ('start',min(begin.values()))]:
            first = min(begin,key=begin.get)
            data[reference] = dict(start_hit=first==target and
                                   list(begin.values()).count(begin[first])==1)
            for duration in (90,120,240,480):
                end = t+duration*10**9
                counts = {k:sum(x<end for x in line) for k,line in times.items()}
                data[reference][str(duration)] = [counts[target],
                    sum(x==max(counts.values()) for x in counts.values()),
                    max(x for k,x in counts.items() if k!=target)]
        rows.append(data)
    require(len(set(labels))==1,'job identity changed')
    return rows


if __name__ == '__main__':
    result = review()
    archive = HERE/'step423.json'
    if archive.exists():
        require(result==json.loads(archive.read_bytes()),'changed aggregate')
    print(json.dumps(result,sort_keys=True))
