"""Aggregate public field coverage only. No raw records are retained."""
from pathlib import Path
from collections import defaultdict
import json
import hashlib
import sys
from urllib.request import urlopen

REVISION = '6c9c337a558547ea01a32a688419b436669475a7'
FILES = {'01_kahn_swarm_dispatch_traces.jsonl': 'deb718374d3e3cd538bb0f8e46e2d14d5f5770925b905850c24cd08907ee4aa6',
         '05_zero_vram_guardrail_telemetry.jsonl': 'ce8d6c371826266e3d7fd7681ad5ce6c86040866f4c377363893ed24a15dd867'}


def records(name):
    url = 'https://raw.githubusercontent.com/BlackBadHope/agentops-10d/'+REVISION+'/data/'+name
    with urlopen(url,timeout=40) as response:
        raw = response.read().replace(b'\r\n',b'\n')
    if hashlib.sha256(raw).hexdigest()!=FILES[name]:
        raise ValueError('digest')
    return [json.loads(line) for line in raw.splitlines()]


def audit(a,b):
    def fields(rows):
        return set().union(*(row.keys() for row in rows))
    byhour = defaultdict(set)
    for row in a:
        byhour[row['utc'][:13]].add(row['run_hash'])
    triage = [x for x in b if x['guardrail_service']=='safety_alert_triage_onnx']
    candidates = [len(byhour[x['utc'][:13]]) for x in triage]
    f,g = fields(a),fields(b)
    return dict(revision=REVISION,files=FILES,workers=len(a),safety=len(b),
        runs=len({x['run_hash'] for x in a}),distinct_workers=len({x['worker_hash'] for x in a}),
        nonempty_gen=sum(x['gen_s'] is not None for x in a),
        alerts=len(triage),known_latency=sum(x['latency_ms'] is not None for x in triage),
        hour_resolution=sum(x['timestamp_resolution']=='hour_bucket_anonymized' for x in triage),
        priority_inferred_from_action=sum(x['prio_imputed_from_action'] is True for x in triage),
        field_counts=[len(f),len(g)],common=sorted(f&g),overlap_record_id=len(
          {x['record_id'] for x in a}&{x['record_id'] for x in b}),
        per_hour_runs=[candidates.count(0),candidates.count(1),sum(n>1 for n in candidates)],
        maximum_runs=max(candidates))


if __name__=='__main__':
    result = audit(*map(records,FILES))
    path = Path(__file__).with_suffix('.json')
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    elif json.loads(path.read_bytes())!=result:
        raise ValueError('changed results')
    print(result)
