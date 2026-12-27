"""Early catalog request and post-hoc recipient ambiguity. Pinned local aggregates only."""
from collections import Counter
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = {
    'moz196':'844ab174500b906c534ce18efcadcced50ed84dd8bceaba76158766de80c3ba3',
    'transfer196':'8c352fceb290d35d5f7b4b4154f0a9975962203e2f3e84d8c9a33b19e79cb6b6',
    'dispatch196':'1b56728e70f700fde867601194b6a3327fe184fe5f7f0864eba7f9bfd37b5af0',
    'allocation196':'b6c454d7c4bf32558a4fc5f8741ff90faa3ed47b1c5d99bdfb3656c5ff75970c',
    'outcome196':'42ac8b0cece2140f5f6574dc0375591a27fcfa76be06b194ae844f73d3fd2176',
    'outcome196d':'a05a732803fa1aa7023988df3942a0066611d17c5e9a527487b80ebcd81ae95e',
}


def require(ok):
    if not ok:
        raise ValueError('input or consistency check failed')


def read(name):
    raw = (HERE / (name+'.json')).read_bytes()
    require(sha256(raw).hexdigest()==PINS[name])
    return json.loads(raw)


def early():
    first = read('moz196')
    second = read('transfer196')
    plans = read('dispatch196')
    require(first.keys() <= second.keys())
    attempts, builds, groups = set(), set(), {}
    times = {key:[] for key in ('id_before_ms','tools_finished_before_ms','plan_after_ms')}
    for group, part in second.items():
        data = first[group] if group in first else part['data']
        jobs = data['rows']
        work = part.get('lists',plans)
        build = data['build']
        require(build not in builds)
        builds.add(build)
        rows = {}
        for row in jobs:
            key = row['task']
            attempt = (group,build,key,row['run'])
            require(key not in rows and row['run']==0 and attempt not in attempts)
            attempts.add(attempt)
            # Four verified artifacts, same release and same catalog target.
            # Guard against using the order in a file as an execution order.
            tools = sorted(row['tools'])
            require(len(tools)==4 and len({tuple(t) for t in tools})==4)
            require(tools==sorted(jobs[0]['tools']))
            at = row['manifest']
            require(row['start']<at and row['fetch_end']<at<work[key]['at'])
            require(all(z['at']>=work[key]['at'] for z in row['prior']))
            times['id_before_ms'].append(at-row['start'])
            times['tools_finished_before_ms'].append(at-row['fetch_end'])
            times['plan_after_ms'].append(work[key]['at']-at)
            rows[key] = at
        groups[group] = rows
    # Allocation files contain no repeat-attempt key. Do not copy evidence
    # from one retry or build to another or merge two uses of a task ID.
    require(len({x[2] for x in attempts})==len(attempts)==40 and len(builds)==7)
    return groups,{k:[min(v),max(v)] for k,v in times.items()}


def audit():
    groups,clock = early()
    allocations = read('allocation196')
    results = read('outcome196')['rows']
    extra = read('outcome196d')['rows']
    require(results.keys().isdisjoint(extra))
    results.update(extra)
    require(set(results)==set().union(*groups.values()) and allocations.keys()==groups.keys())
    total,detail = Counter(),[]
    for group,rows in groups.items():
        # No information about the eventual family of a job is available
        # at the catalog request. Filtering by it below is a sensitivity test.
        record = allocations[group]
        require(record.keys()=={k for k in rows if results[k]['family']=='web-platform'})
        scopes,actual = {},{}
        for k,r in record.items():
            require(r['links']==1 and r['scheduler']==r['dispatch'])
            require(results[k]['test_end']>=results[k]['test_start']>rows[k])
            scopes[k]=frozenset(r['scheduler'])
            actual[k]=frozenset(r['observed'])
            require(actual[k] and (not scopes[k] or scopes[k]&actual[k]))
        full = {k for k in scopes if scopes[k]}
        size = Counter(len(scopes[k]) for k in full)
        count = Counter(jobs=len(rows),web=len(record),complete=len(full),
                        one_size=sum(v==1 for v in size.values()),
                        different_scopes=len({scopes[k] for k in full}))
        def candidates(i, pool):
            # Unknown lists cannot eliminate an alternative. Test paths are
            # outcomes only. Do not impose one-to-one use of allowed scopes.
            return {k for k in pool if not scopes.get(k) or scopes[k]&actual[i]}
        unique = {}
        for arm,pool in [('complete',full),('web',set(record)),('all',set(rows))]:
            unique[arm] = {i for i in full if candidates(i,pool)=={i}}
            n = len(unique[arm])
            count[arm+'_unique'] = n
            count[arm+'_pairs'] = n*(n-1)//2
            count[arm+'_nonreused'] = n//2
        for i,j in combinations(rows,2):
            count['pairs']+=1
            if i not in record or j not in record:
                count['outside_web_pair']+=1
                continue
            count['web_pair']+=1
            require(record[i]['observed'][0]!=record[j]['observed'][0])
            if i not in full or j not in full:
                count['missing_pair']+=1
                continue
            count['full_pair']+=1
            cross = int(bool(actual[i]&scopes[j]))+int(bool(actual[j]&scopes[i]))
            count['cross_'+str(cross)]+=1
            count['same_size_pair']+=int(len(scopes[i])==len(scopes[j]))
            count['same_size_all_unique']+=int(len(scopes[i])==len(scopes[j])
                                                and {i,j}<=unique['all'])
        require(count['pairs']==count['outside_web_pair']+count['missing_pair']+count['full_pair'])
        require(count['all_pairs']<=count['web_pairs']<=count['complete_pairs']<=count['cross_0'])
        total.update(count)
        detail.append(dict(count))
    require((total['pairs'],total['web_pair'],total['full_pair'],total['cross_0'])==(112,91,72,69))
    return dict(catalog_clock_ms=clock,counts=total,per_build=detail,
                delivery_to_observer=None,confirmed_receiver_attempt=None,incident_phases=None)


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
