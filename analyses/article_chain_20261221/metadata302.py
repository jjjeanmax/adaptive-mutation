"""Read the pinned MOLE metadata only. Local projections never go to Git."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
import duckdb

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
M = LAB / 'workflow_phase_link_public/mole'
sys.path.insert(0,str(M))
import upstream as u
PLAN = json.loads((M/'daily_plan.json').read_bytes())
NAMES = ['gpt53','qwen36_27b','deepseek_v4_flash','kimi_k26']
SQL = {
  'observed': """SELECT sha256(task_id) sid, sha256(account) actor,
     epoch_us(ts::TIMESTAMPTZ) stamp, substr(ts,1,10) AS dt, service, action,
     resource_hash obj, args_hash arg, exit_code=0 ok
   FROM meta WHERE (service='owncloud' AND action IN
     ('read_file','read_bytes','write_file','delete')) OR
     (service='gitlab' AND action IN ('commit','read_file'))
   ORDER BY stamp,sid,actor,service,action,obj,arg,ok,dt""",
  'reference': """SELECT sha256(task_id) sid, sha256(account) actor,
     substr(sim_ts,1,10) AS dt, session_mode FROM meta ORDER BY ALL""",
  'outcomes': """SELECT sha256(account) actor, date, outcome FROM meta ORDER BY ALL"""
}


def must(ok):
    if not ok:
        raise ValueError('inconsistent projection or reference')


def project(directory,name,part):
    directory.mkdir(exist_ok=True,parents=True)
    split = name + '_single_day'
    manifest = u.MANIFEST['files'][split]
    source = {'observed':manifest['audit'],'reference':manifest['transcripts'],
              'outcomes':[PLAN['source_labels'][split]]}[part]
    target = directory / (name+'-'+part+'.parquet')
    key = sha256((SQL[part]+json.dumps(source,sort_keys=True)).encode()).hexdigest()
    signature = target.with_suffix('.sum')
    if target.exists() and signature.exists():
        must(signature.read_text() == key+' '+u.digest(target))
        return target
    with duckdb.connect() as con:
        con.execute("SET threads=3")
        con.execute("SET TimeZone='UTC'")
        con.execute('SET enable_progress_bar=false')
        con.execute("SET http_timeout=120")
        for file in source:
            u.verify_identity(file)
        con.read_parquet([u.BASE+f['path'] for f in source]).create_view('meta')
        con.sql(SQL[part]).write_parquet(str(target),compression='zstd')
    signature.write_text(key+' '+u.digest(target),encoding='ascii')
    return target


def fetch(args):
    folder,name,part = args
    for attempt in range(3):
        try:
            path = project(folder,name,part)
            print(name,part,u.digest(path)[:12],flush=True)
            return
        except Exception as exc:
            print(name,part,'retry',attempt,type(exc).__name__,flush=True)
            if attempt==2:
                raise RuntimeError('failed projection '+name+' '+part) from None
            time.sleep(2**attempt)


if __name__=='__main__':
    folder = Path(sys.argv[1])
    jobs = [(folder,n,'observed') for n in NAMES]+[(folder,NAMES[0],'reference')]
    if sys.argv[2:] == ['test']:
        jobs = [(folder,n,p) for n in NAMES for p in ['reference','outcomes']]
    else:
        must(not sys.argv[2:])
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(fetch,jobs))
