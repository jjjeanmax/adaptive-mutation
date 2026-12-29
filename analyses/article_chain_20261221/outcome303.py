"""Separate retrospective link to the publisher's day outcomes. Aggregates only."""
import json
from pathlib import Path
import sys
from capture303 import connection, HERE, must, u, SEAL
from delivered303b import check_stream
from metadata302 import project

OUT = HERE/'outcome303.json'


def measure(cache):
    with connection() as c:
        summary = check_stream(cache,c)
        must(summary==json.loads((HERE/'delivered303b.json').read_bytes())['results'])
        c.read_parquet(str(project(cache.parent/'data','qwen36_27b','outcomes'))).create_view('days')
        must(c.sql("select count(*)=count(distinct (actor,date)) from days").fetchone()[0])
        c.sql("""create temp table annotated as
              select r.sid,r.obj,r.actor,r.positive,r.y,d.outcome,d.date,
                     (s.obj is not null) tight,(e.obj is not null) matched_text,(p.obj is not null) paired
              from ranked r left join days d on d.actor=r.actor
                and cast(to_timestamp(r.stamp/1000000) as date)=d.date::date
              left join pairs p on p.obj=r.obj and r.sid in (p.sb,p.sa)
              left join evidence e on e.obj=r.obj and r.sid in (e.sb,e.sa)
              left join strict s on s.obj=r.obj and r.sid in (s.sb,s.sa)""")
        must(c.sql('select count(*) from annotated').fetchone()[0]==101141)
        result = {}
        for cohort in ('paired','matched_text','tight'):
            side = {}
            for value in (0,1):
                data = c.sql(f"""select coalesce(outcome,'unlabeled'), count(*),
                        count(distinct (actor,date)),count(distinct sid),sum(y)
                        from annotated where {cohort} and positive={value} group by 1""").fetchall()
                side[str(value)] = {k:[n,days if k!='unlabeled' else None,se,alert]
                                      for k,n,days,se,alert in data}
            result[cohort] = side
            print(cohort,side)
        return result


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    doc = measure(Path(sys.argv[1]))
    s = json.dumps(dict(results=doc,seal=u.digest(SEAL),program=u.digest(Path(__file__)),
                        prior=u.digest(HERE/'delivered303b.py')),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(s)
    must(OUT.read_text('utf8')==s)
