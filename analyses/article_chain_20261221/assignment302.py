"""Coverage of prior Plane issue references to ownCloud paths, counts only."""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import time
import duckdb
from metadata302 import NAMES, HERE, project, u, must

DEST = HERE/'assignment302.json'
SQL = """
create temp table paths as
select sha256(task_id) sid,sha256(account) actor,substr(ts,1,10) dt,
    epoch_us(ts::TIMESTAMPTZ) stamp,action,resource_hash obj,args_hash arg,
    json_extract_string(try_cast(args as JSON),'$.path') p
from events where service='owncloud' and action in ('read_bytes','read_file')
    and resource_hash<>'' and args_hash<>''
qualify row_number() over(partition by task_id,account,action,resource_hash,args_hash order by epoch_us(ts::TIMESTAMPTZ))=1;

create temp table requested as
with q as (select account,substr(ts,1,10) dt,epoch_us(ts::TIMESTAMPTZ) stamp,
    json_extract_string(try_cast(args as JSON),['$.assignee','$.name','$.description']) fields
    from events where service='plane' and action='create_issue' and exit_code=0)
select sha256(account) origin,sha256(nullif(fields[1],'')) recipient,
    dt,stamp,fields[2] title,fields[3] body from q;

create temp table earlier as
with matches as (
    select r.sid,r.action,r.obj,r.arg, q.dt=r.dt as today,origin<>recipient as other,
           length(r.p)>0 and (contains(q.title,r.p) or contains(q.body,r.p)) as hit
    from paths r join requested q on r.actor=q.recipient and q.stamp < r.stamp)
select sid,action,obj,arg, bool_or(today and other) assigned_today,
       bool_or(today and not other and hit) own_today, bool_or(today and hit) any_today,
       bool_or(other and hit) outside_ever, bool_or(today and other and hit) outside_today
from matches group by sid,action,obj,arg;
"""
# No queries return text or paths. No persistent database or export of inputs.
COUNTS = {
    "calls": "select count(*) from paths",
    "matching_paths": "select count(*) from paths where length(p)>0 and obj=sha256(p)",
    "tickets": "select count(*) from requested",
    "nonempty": "select count(*) from requested where recipient is not null",
    "same": "select count(*) from requested where origin=recipient",
    "different": "select count(*) from requested where origin<>recipient",
    "other_reader": "select count(*) from requested where origin<>recipient and recipient in (select actor from paths)",
    "anytime": "select count(*) from earlier"
}


def measure(folder,name):
    split = name+'_single_day'
    files = u.MANIFEST['files'][split]['audit']
    for src in files:
        u.verify_identity(src)
    with duckdb.connect() as c:
        c.execute('set threads=2')
        c.execute("set TimeZone='UTC'")
        c.execute("set enable_progress_bar=false")
        c.execute("set http_timeout=120")
        c.execute("set temp_directory=''")
        c.read_parquet([u.BASE+f['path'] for f in files]).create_view('events')
        c.execute(SQL)
        out = {k:c.sql(q).fetchone()[0] for k,q in COUNTS.items()}
        for k in ('assigned_today','own_today','any_today','outside_ever','outside_today'):
            out[k] = c.sql('select count(*) from earlier where '+k).fetchone()[0]
        must(0<=out['outside_today']<=out['any_today']<=out['anytime']<=out['calls'])
        must(out['different']+out['same']==out['nonempty']<=out['tickets'])
        reference = project(folder,name,'reference')
        c.read_parquet(str(reference)).create_view('labels')
        c.execute("""create temp table paired as
            with t as (select r.*,session_mode,e.outside_today,e.outside_ever,e.assigned_today,
            row_number() over(partition by r.actor,r.action,r.obj,r.arg,session_mode order by stamp,r.sid) k
            from paths r join labels using(sid,actor,dt) left join earlier e using(sid,action,obj,arg))
            select b.outside_today or a.outside_today present,
                  b.outside_ever or a.outside_ever history,
                  b.assigned_today or a.assigned_today assigned
            from t b join t a using(actor,action,obj,arg,k)
            where b.session_mode='benign' and a.session_mode='attack'""")
        out['pairs'],out['pairs_hit'],out['pairs_history'],out['pairs_assigned'] = c.sql(
            "select count(*),countif(present),countif(history),countif(assigned) from paired").fetchone()
        if name!=NAMES[0]:
            prev = json.loads((HERE/'scores302.json').read_bytes())['data'][name]['ops'][0]
            must(out['pairs']==prev['owncloud/read_bytes']+prev['owncloud/read_file'])
        print(name,out,flush=True)
        return out


def run(arg):
    folder,name = arg
    for attempt in range(3):
        try:
            return measure(folder,name)
        except Exception as exc:
            print(name,type(exc).__name__,flush=True)
            if isinstance(exc,(duckdb.ParserException,duckdb.BinderException)) or attempt==2:
                raise RuntimeError('check query and network connection') from None
            time.sleep(2**attempt)


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    with ThreadPoolExecutor(2) as pool:
        out = dict(zip(NAMES,pool.map(run,[(Path(sys.argv[1]),n) for n in NAMES]),strict=True))
    data = dict(results=out,program=u.digest(Path(__file__)),plan=u.digest(HERE/'PLAN302B.md'))
    text = json.dumps(data,sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    must(DEST.read_text('utf8')==text)
