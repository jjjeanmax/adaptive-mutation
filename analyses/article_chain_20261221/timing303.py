"""Paired lower bounds on time to a new observation, never decision latency."""
import json
from pathlib import Path
import sys
from collections import Counter, defaultdict
from capture303 import connection, must, HERE, u, parse
from delivered303b import ACTIONS, TEXT, check_stream, strings

OUT = HERE/'timing303.json'


def measure(c,pairs,links):
    readings = {}
    uses = defaultdict(list)
    for sid,op,obj,t,clock,ok,args in c.sql("""select sha256(task_id),service||'.'||action,
            resource_hash,epoch_us(ts::TIMESTAMPTZ),real_ts,exit_code=0,args from audit
            where sha256(task_id) in (select sid from needed)""").fetchall():
        if op==TEXT and (sid,obj) in links:
            must((sid,obj) not in readings)
            readings[sid,obj] = (t,clock)
        if op in ACTIONS:
            uses[sid].extend((op,t,clock,ok,v) for v in strings(parse(args)))
    out = defaultdict(Counter)
    for sb,sa,obj,h,tb,ta,tight in pairs:
        for sid,stamp,role in [(sb,tb,'benign'),(sa,ta,'target')]:
            t,clock = readings[sid,obj]
            must(stamp==t)
            times,anytimes = set(),set()
            for v,full,line,repeat,ops,before in links[sid,obj]:
                if not line or repeat or not ops:
                    continue
                pre = any(tw<=t and v in val for _,tw,_,_,val in uses[sid])
                for op,tw,tc,ok,val in uses[sid]:
                    if op in ops and ok and v in val:
                        if tc>clock and tw>=t:
                            anytimes.add((tc-clock,tw-t))
                        if tw>t and not pre:
                            times.add((tc-clock,tw-t))
            for cohort in ['same']+(['strict'] if tight else []):
                for title,values in [('strict_order',times),('allow_ties',anytimes)]:
                    k = cohort+'_'+role+'_'+title
                    out[k]['n'] += 1
                    if not values:
                        continue
                    out[k]['seen'] += 1
                    duration,sim = min(values)
                    out[k]['nonpositive'] += int(duration<=0)
                    out[k]['real_under_250'] += int(0<duration<.250)
                    out[k]['sim_under_250'] += int(0<sim<250000)
                    out[k]['tied'] += int(sim==0)
                    micro = round(duration*1e6)
                    out[k]['min_us'] = min(out[k].get('min_us',micro),micro)
                    out[k]['max_us'] = max(out[k].get('max_us',micro),micro)
    return dict(out)


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    timing = {}
    with connection() as c:
        summary = check_stream(Path(sys.argv[1]),c,lambda *a:timing.update(measure(*a)))
    must(summary==json.loads((HERE/'delivered303b.json').read_bytes())['results'])
    for k in summary:
        if not k.endswith('both'):
            must(timing[k+'_strict_order']['seen']==summary[k]['distinct_line_later_only'])
    print(timing)
    data = json.dumps(dict(stats=timing,pins={p.name:u.digest(p) for p in (Path(__file__),
           HERE/'delivered303b.py',HERE/'delivered303b.json')}),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(data)
    must(OUT.read_text('utf8')==data)
