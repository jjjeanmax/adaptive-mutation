"""Reconstruct the read_file and read_bytes overlap in 302 separately."""
import json
from pathlib import Path
import sys
import duckdb
from metadata302 import HERE, NAMES, must, project, u

DEST = HERE/'nested303.json'


def count(cache,name):
    with duckdb.connect() as c:
        c.execute('set threads=2')
        c.read_parquet(str(project(cache,name,'observed'))).create_view('a')
        c.read_parquet(str(project(cache,name,'reference'))).create_view('r')
        c.sql("""create temp table t as select sid,actor,dt,obj,arg,
                 countif(action='read_file') f,countif(action='read_bytes') b,
                 min(stamp) filter(action='read_file') tf,
                 min(stamp) filter(action='read_bytes') tb
                 from a where service='owncloud' and action in ('read_file','read_bytes')
                 and obj<>'' and arg<>'' group by all""")
        out = {}
        out['files'],out['bytes'],out['both'],out['same_start'],out['single_same_start'] = c.sql("""
            select countif(f>0),countif(b>0),countif(f>0 and b>0),countif(tf=tb),
            countif(f=1 and b=1 and tf=tb) from t""").fetchone()
        c.sql("""create temp table pairs as with starts as (
          select sid,actor,obj,arg,session_mode,k,stamp from t join r using(sid,actor,dt)
          unpivot(stamp for k in (tf,tb))), ordered as (
          select *, row_number() over(partition by actor,obj,arg,k,session_mode order by stamp,sid) idx
          from starts)
          select a.actor,a.obj,a.arg,a.k,a.sid as day1,b.sid as day0,a.stamp s1,b.stamp s0
          from ordered a join ordered b using(actor,obj,arg,k,idx)
          where a.session_mode='attack' and b.session_mode='benign'""")
        out['file_pairs'],out['byte_pairs'] = c.sql("select countif(k='tf'),countif(k='tb') from pairs").fetchone()
        out['overlap'],out['same_stamps'] = c.sql("""
            select count(*),countif(a.s1=b.s1 and a.s0=b.s0) from pairs a join pairs b
            using(actor,obj,arg,day1,day0) where a.k='tf' and b.k='tb'""").fetchone()
        if name!=NAMES[0]:
            old = json.loads((HERE/'scores302.json').read_bytes())['data'][name]['ops'][0]
            must(out['file_pairs']==old['owncloud/read_file'] and out['byte_pairs']==old['owncloud/read_bytes'])
        return out


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    result = {}
    for n in NAMES:
        result[n] = count(Path(sys.argv[1]),n)
        print(n,result[n],flush=True)
    raw = json.dumps(dict(program=u.digest(Path(__file__)),data=result),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    must(DEST.read_text('utf8')==raw)
