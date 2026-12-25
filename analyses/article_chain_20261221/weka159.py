"""Passive comparison of delayed ownership inference and archive links.

No identifiers or payloads are exported. Group membership is the proxy's
reconstruction. Only timestamps of strictly earlier launches are given to
the predictor. Concurrency is a retrospective reporting stratum.
"""
from collections import Counter
from decimal import Decimal
from hashlib import file_digest
import json
from pathlib import Path
import sys


SHA = '8e0f7cba9bbd40fc28af41bccc8afccf839bc77d081fb11c210a2939eb1215f5'
REPORT = Path(__file__).with_suffix('.json')


def require(ok):
    if not ok:
        raise ValueError('inconsistent proxy metadata')


def time(x):
    require(type(x) in (int, Decimal) and Decimal(x).is_finite() and x >= 0)
    return Decimal(x)


def latest(starts, t):
    """No completion information. A simultaneous start is not yet visible."""
    prior = [i for i,start in enumerate(starts) if start<t]
    if not prior:
        return None
    last = max(starts[i] for i in prior)
    owners = [i for i in prior if starts[i]==last]
    return owners[0] if len(owners)==1 else None


def groups_of(entries):
    seen = set()
    for entry in entries:
        if entry['type']!='subagent':
            continue
        key = entry['agent_id']
        require(type(key) is str and key and key not in seen)
        seen.add(key)
        calls = [(time(r['t']),time(r['api_time'])) for r in entry['requests']]
        start = time(entry['t'])
        require(calls and start==min(t for t,_ in calls))
        yield start, time(entry['duration_ms']), calls


def measure(groups):
    starts = [s for s,_,_ in groups]
    # Spans reconstructed from request metadata, only for retrospective strata.
    ends = [max(t+d for t,d in calls) for _,_,calls in groups]
    counts = Counter(groups=len(groups), traces=1, with_groups=int(bool(groups)))
    stamps = Counter(t for _,_,calls in groups for t,_ in calls)
    counts['repeated_t_extra'] = sum(n-1 for n in stamps.values())
    counts['equal_starts_extra'] = len(starts)-len(set(starts))
    strata = {kind:Counter(right=0,wrong=0,unknown=0,n=0)
              for kind in ('onset','later_single','later_parallel')}
    for i,(start,duration,calls) in enumerate(groups):
        counts['duration_diff_at_least_ms'] += abs((ends[i]-start)*1000-duration)>=1
        for t,_ in calls:
            answer = latest(starts,t)
            # No ordering within a timestamp. All tied first calls are onsets.
            if t==start:
                kind = 'onset'
            elif any(s<=t<ends[j] for j,s in enumerate(starts) if i!=j):
                kind = 'later_parallel'
            else:
                kind = 'later_single'
            c = strata[kind]
            c['n']+=1
            c['unknown' if answer is None else 'right' if answer==i else 'wrong']+=1
            counts['inner']+=1
    counts['parallel_traces']=int(strata['later_parallel']['n']>0)
    counts['parallel_error_traces']=int(strata['later_parallel']['wrong']>0)
    return counts,strata


def run(path):
    counts,table,seen = Counter(),{},set()
    with path.open('rb') as f:
        require(file_digest(f,'sha256').hexdigest()==SHA)
        f.seek(0)
        for line in f:
            trace = json.loads(line,parse_float=Decimal)
            sid = trace['id']
            require(type(sid) is str and sid and sid not in seen)
            seen.add(sid)
            entries = trace['requests']
            summary,rows = measure(list(groups_of(entries)))
            counts.update(summary)
            counts['main']+=len(entries)-summary['groups']
            for name,c in rows.items():
                table.setdefault(name,Counter()).update(c)
        f.seek(0)
        require(file_digest(f,'sha256').hexdigest()==SHA)
    require((counts['traces'],counts['groups'],counts['main'],counts['inner'])==
            (219,1994,37732,40367))
    require(sum(c['n'] for c in table.values())==counts['inner'])
    return dict(sha256=SHA,counts=counts,latest_prior_start=table)


if __name__=='__main__':
    require(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']))
    result = run(Path(sys.argv[1]))
    if sys.argv[2:]:
        with REPORT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    require(json.loads(REPORT.read_bytes())==result)
    print(json.dumps(result,sort_keys=True))
