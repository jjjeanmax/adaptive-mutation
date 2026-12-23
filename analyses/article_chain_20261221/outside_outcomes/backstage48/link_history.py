"""Mask the current link and count preceding corroboration in each published run.

Retrospective event time only. Strictly earlier links are assumed known, even
if the masked row would have been ambiguous. No agent, label or target data.
"""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import groupby
import json
from pathlib import Path
import re

import source
import verify

PATH = Path(__file__).with_name('keys.json')
FIELDS = ('step','process','pid')
MODES = ((0,), (1,), (2,), (0,1), (0,1,2))


def collect(snapshot):
    ids, indicator = source.incident()
    output = []
    # Each alias only preserves equality inside one run. Never infer identity
    # across workers from text, or transfer mappings between different runs.
    with ThreadPoolExecutor(2) as pool:
        for run, page, jobs in zip(ids, pool.map(source.metadata,
                (source.PUBLIC+str(i) for i in ids)), snapshot['reported'], strict=True):
            view = source.observed(page)
            source.require(len(view)==2,'missing pair')
            pair = []
            tables = [dict() for _ in FIELDS]
            for key, job in zip(sorted(view),jobs,strict=True):
                events = []
                prefix = f'https://github.com/backstage/backstage/actions/runs/{run}/job/{key}'
                for row in view[key]['steps']:
                    m = re.fullmatch(re.escape(prefix)+r'#step:(\d+):\d+',row['stepUrl'])
                    source.require(m,'invalid job or step')
                    signature = []
                    for table, field in zip(tables, (m[1],row['processName'],row['pid']),strict=True):
                        source.require(field is None or type(field) is str,'changed format')
                        token = field.strip() if field else ''
                        signature.append(table.setdefault(token,len(table)+1) if token else None)
                    events.append((source.nanos(row['timestamp']),row['destination']==indicator,signature))
                events.sort(key=lambda t: t[:2])
                start=source.nanos(view[key]['startedAt'])
                source.require([t-start for t,_,_ in events]==
                               [t-job['source'][0] for t in job['events']], 'timestamps changed')
                source.require([i for i,(_,marked,_) in enumerate(events) if marked]==job['matches'],
                               'matches changed')
                pair.append([v for _,_,v in events])
            output.append(pair)
    return output


def evaluate(pairs, features, columns, use_interval=False):
    counts = Counter()
    for jobs, codes in zip(pairs,features,strict=True):
        rows = []
        for j,(job,series) in enumerate(zip(jobs,codes,strict=True)):
            for i,(stamp,fields) in enumerate(zip(job['events'],series,strict=True)):
                key = tuple(fields[k] for k in columns)
                rows.append((stamp,j,key,i in job['matches']))
        seen = defaultdict(set)
        for t, group in groupby(sorted(rows,key=lambda x:x[0]), key=lambda x:x[0]):
            batch = list(group)
            for _,j,key,marked in batch:
                active = [k for k,job in enumerate(jobs) if verify.covers(job,'gh',t)] if use_interval else []
                if use_interval and len(active)==1:
                    category='correct' if j==active[0] else 'wrong'
                elif use_interval and not active:
                    category='outside'
                elif None in key:
                    category='missing'
                elif not seen[key]:
                    category='first'
                elif len(seen[key])>1:
                    category='mixed'
                else:
                    category='correct' if j in seen[key] else 'wrong'
                counts[category]+=1
                counts['rows']+=1
                if marked:
                    counts['marked_'+category]+=1
                    counts['marked']+=1
            for _,j,key,_ in batch:
                if None not in key:
                    seen[key].add(j)
    return dict(counts)


def read():
    snapshot = json.loads(verify.SNAPSHOT.read_bytes())
    verify.verify(snapshot)
    return snapshot


def report(snapshot,features,use_interval=False):
    return {'+'.join(FIELDS[i] for i in mode):evaluate(snapshot['reported'],features,mode,use_interval)
            for mode in MODES}


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh',action='store_true')
    args = parser.parse_args()
    snapshot = read()
    features = json.loads(PATH.read_bytes())
    source.require(verify.digest(features)=='ebc11a2859925cd460643daf9ed8d4a226301771e7c3c79e549b72faa3f69cfb',
                   'opaque feature codes changed')
    if args.refresh:
        source.require(collect(snapshot)==features,'source changed')
    for intervals in (False,True):
        print('use final job intervals',intervals)
        print(json.dumps(report(snapshot,features,intervals),indent=2,sort_keys=True))
