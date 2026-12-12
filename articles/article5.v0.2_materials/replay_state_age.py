"""Re-evaluate historical binary GT at delayed consumer times (offline only)."""
import ast
import csv
import hashlib
import json
import sys
from decimal import Decimal
from pathlib import Path

DELAYS_MS = (0, 100, 250, 500, 1000, 2000)

def gt(task, t):
    start = task['begin_QPC_ns']
    end = task['end_QPC_ns']
    if t < start[0] or end and t >= end[1]:
        return '0'
    if end and start[1] <= t < end[0]:
        return '1'
    return 'unknown'

def aggregate(tasks, time):
    labels = [gt(x,time) for x in tasks]
    return '1' if '1' in labels else 'unknown' if 'unknown' in labels else '0'

def run(path, dest):
    with (path/'CAUSAL_DEV3_BOUNDS.csv').open(encoding='utf-8-sig',newline='') as f:
        tasks = [ast.literal_eval(row['Relative bounds record']) for row in csv.DictReader(f)]
    with (path/'DEV3_all_original_ticks.csv').open(encoding='utf-8-sig',newline='') as f:
        ticks = list(csv.DictReader(f))
    times = [int(Decimal(r['tick_offset_seconds'])*10**9) for r in ticks]
    assert times == sorted(set(times)) and len(tasks)==3 and len(ticks)==25
    for r,t in zip(ticks,times):
        assert aggregate(tasks,t)==r['aggregate_inventory_GT']
        assert r['actual_W_model_prediction']=='unknown' and r['concurrent_telemetry_collected']=='False'
    rows=[]; summary=[]
    for delay in DELAYS_MS:
        vals={'delay_ms':delay,'all':len(times),'within':0,'outside':0,'known_both':0,'changed':0,'zero_to_one':0,'one_to_zero':0,'unknown_origin':0,'known_to_unknown':0}
        for t in times:
            later=t+delay*10**6
            a=aggregate(tasks,t)
            b=aggregate(tasks,later) if later<=max(times) else 'outside'
            rows.append([t,later,delay,a,b])
            if b=='outside':
                vals['outside']+=1
                continue
            vals['within']+=1
            if a=='unknown':vals['unknown_origin']+=1
            elif b=='unknown':vals['known_to_unknown']+=1
            else:
                vals['known_both']+=1
                vals['changed']+=a!=b
                vals['zero_to_one']+=a=='0' and b=='1'
                vals['one_to_zero']+=a=='1' and b=='0'
        assert vals['within']+vals['outside']==vals['all'] and vals['known_both']+vals['unknown_origin']+vals['known_to_unknown']==vals['within']
        summary.append(vals)
    with (dest/'delayed_ticks.csv').open('w',newline='',encoding='utf-8') as f:
        wr=csv.writer(f);wr.writerow(['t_ns','t_plus_delay_ns','delay_ms','gt_origin','gt_at_delayed_use']);wr.writerows(rows)
    result={'dataset':'single actual DEV3 finite registry','source_sha256':{k:hashlib.sha256((path/k).read_bytes()).hexdigest() for k in ('CAUSAL_DEV3_BOUNDS.csv','DEV3_all_original_ticks.csv')},'rows':summary}
    (dest/'delay_summary.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':run(Path(sys.argv[1]),Path(sys.argv[2]))
