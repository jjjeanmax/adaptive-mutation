"""Independently verify positive events in the provisional stand v2 journals."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys


def require(ok):
    if not ok:
        raise ValueError('inconsistent technical control')


def key(row):
    return tuple(row[k] for k in ('run_id','block','session','task','operation'))


def recount(folder):
    sums={f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
          for f in folder.glob('*.jsonl')}
    require(sha256(json.dumps(sums,sort_keys=True).encode()).hexdigest()==
            '63e5cf17d46a348db84e34a94425e17a8d41a7f89a4c0aa47b52e53e32cce94d')
    events=[]
    for path in sorted(folder.glob('*.jsonl')):
        rows=list(map(json.loads,path.read_bytes().splitlines()))
        require(rows and all(r['clock_id']==rows[0]['clock_id'] and r['seq']==i+1
                             for i,r in enumerate(rows)))
        events.extend(rows)
    def stream(role,kind):
        return [r for r in events if r['role']==role and r['event']==kind]
    declared=stream('coordinator','declare')
    roster={key(r):r for r in declared}
    require(len(declared)==len(roster)==14 and len({k[0] for k in roster})==1)
    names={r['block']:r['control'] for r in stream('coordinator','declare_block')}
    start={key(r):r for r in stream('recipient','open')}
    ack=stream('coordinator','open_acknowledged')
    require(roster.keys()==start.keys()=={key(r) for r in ack}
            and len(ack)==len(stream('recipient','open'))==14)
    for r in ack:
        opening=start[key(r)]
        require((r['recipient_clock_id'],r['ack_seq'])==(opening['clock_id'],opening['seq']))
    results={name:Counter() for name in sorted(names.values())}
    seen=set()
    for r in stream('recipient','part'):
        k=key(r)
        item=(k,r['part'])
        require(item not in seen and r['part'] in (1,2,3))
        seen.add(item)
        require(r['clock_id']==start[k]['clock_id'] and r['payload_bytes']>0)
        expected={t['part']:t['sha256'] for t in roster[k]['parts']}
        cell=results[names[r['block']]]
        if r['payload_sha256']!=expected[r['part']]:
            cell['payload_mismatch']+=1
            continue
        delta=r['perf_ns']-start[k]['perf_ns']
        require(delta>=0)
        cell['parts']+=1
        if delta<=3_000_000_000:
            cell['parts_by_3s']+=1
    planned={(key(r),t['request_id']):t['slot'] for r in declared for t in r['planned']}
    require(len(planned)==len({p[1] for p in planned})==56)
    windows={r['block']:r for r in stream('meter','block_open')}
    sites=set()
    for r in stream('meter','request'):
        k=key(r)
        item=(k,r['request_id'])
        require(k in roster and item not in sites)
        sites.add(item)
        cell=results[names[r['block']]]
        cell['requests']+=1
        is_planned=item in planned
        require(r['planned']==is_planned and (not is_planned or r['req_seq']==planned[item]))
        t=windows[r['block']]
        require(t['clock_id']==r['clock_id'])
        if not t['perf_ns']<=r['sent_perf_ns']<t['perf_ns']+t['duration_ns']:
            require(not is_planned)
            cell['outside_window']+=1
        if is_planned:
            cell['planned']+=1
        dt=r['answered_perf_ns']-r['sent_perf_ns']
        require(dt==r['latency_ns'] and dt>=0 and r['status']=='ok')
        if dt>100_000_000:
            cell['planned_late' if is_planned else 'other_late']+=1
    service = [r['request_id'] for r in stream('service','answer')]
    require(len(sites)==len(service)==len(set(service))==503 and set(service)=={rid for k,rid in sites})
    for k,rid in planned.keys()-sites:
        results[names[k[1]]]['missing']+=1
    return results


if __name__=='__main__':
    print(json.dumps(recount(Path(sys.argv[1])),indent=2))
