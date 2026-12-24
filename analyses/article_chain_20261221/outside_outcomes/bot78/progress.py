"""Passive prefix audit. Current-time events are visible only in the inclusive comparison.
Source order is not used to break same-time ties. Only summaries leave this process.
"""
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify import attributes, get, FILES, ns


def replay(stream, inclusive, drop):
    # The opaque row reference is returned for scoring, never used for classification.
    ever, strict, partial = set(), set(), set()
    live = {}
    contiguous = set()
    for t, group in groupby(stream,key=lambda x:x[0]):
        now = list(group)
        current = defaultdict(set)
        for _, _, job, key, _ in now:
            current[job].add(key)
        for job, keys in current.items():
            if len(keys) != 1:
                raise ValueError('simultaneous work, segment comparator not defined')
            k, = keys
            if k is not None and live.get(job) != k:
                live[job] = k
                contiguous.discard(job)

        def incorporate():
            for _, _, job, k, is_error in now:
                if not is_error:
                    continue
                ever.add(job)
                if k is None:
                    partial.add(job)
                else:
                    strict.add((job,k))
                    contiguous.add(job)
        if inclusive:
            incorporate()
        for _, i, job, k, _ in now:
            pair = ((job,k) in strict) if k is not None else None
            if drop and job in partial and not pair:
                pair = None
            segment = (job in contiguous) if k is not None and job not in partial else None
            yield i,(job in ever, pair, segment)
        if not inclusive:
            incorporate()


def audit(bot, process):
    rows = [json.loads(line[line.index('{'):]) for line in bot.decode('utf-8-sig').splitlines() if line.strip()]
    raw = [(ns(r['timeStamp']),i,r['jobId'],str(r['Ordnungsbegriff']),r['level']=='Error')
           for i,r in enumerate(rows)]
    raw.sort()
    visibility = {}
    # Reconstruct each stream without any business-process data.
    for missing in (False,True):
        stream = [(t,i,j,None if missing and err else k,err) for t,i,j,k,err in raw]
        for inclusive in (False,True):
            visibility[missing,inclusive] = dict(replay(stream,inclusive,missing))
    # Only now open the retrospective reference and identify the scoring instants.
    status = {attributes(e)['RPA_Exec_Nr']:attributes(e)['success']
              for tr in ET.fromstring(process).findall('{*}trace') for e in tr.findall('{*}event')
              if attributes(e)['bot']=='true'}
    by_key = defaultdict(dict)
    for t,i,_,k,_ in raw:
        by_key[k].setdefault(t,i)
    if len(status)!=20 or status.keys()!=by_key.keys():
        raise ValueError('incomplete business linkage')
    result = {}
    for (missing,inclusive), estimates in visibility.items():
        name = ('missing' if missing else 'intact') + ('_through' if inclusive else '_before')
        stats = defaultdict(Counter)
        for k,times in by_key.items():
            ids = [times[t] for t in sorted(times)[:-1]]
            if not ids:
                raise ValueError('no pre-final point')
            end = max(times)
            label = status[k]
            for col,method in enumerate(('run','order','segment')):
                c = stats[method+'_'+label]
                values = [estimates[i][col] for i in ids]
                c['cases'] += 1
                c['moments'] += len(ids)
                c['at_start'] += values[0] is True
                c['unknown_at_start'] += values[0] is None
                c['ever_positive'] += True in values
                c['ever_unknown'] += None in values
                c['positive'] += values.count(True)
                c['unknown'] += values.count(None)
                # Compare against a separately recomputed prefix on original rows.
                first = min((t for t,_,_,key,err in raw if key==k and err),default=end+1)
                foreign = [v is True and (t<first or (not inclusive and t==first))
                           for v,t in zip(values,sorted(times)[:-1],strict=True)]
                c['foreign_moments'] += sum(foreign)
                c['foreign_cases'] += any(foreign)
        result[name] = stats
    return result


if __name__ == '__main__':
    directory = Path(sys.argv[1]) if len(sys.argv)>1 else None
    data = audit(*(get(f,directory) for f in FILES))
    expected = HERE/'progress.json'
    if expected.exists() and json.loads(expected.read_bytes()) != data:
        raise ValueError('prefix counts changed')
    print(json.dumps(data,indent=2,sort_keys=True))
