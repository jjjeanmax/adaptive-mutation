"""Secondary timestamp sensitivity on GPT only, using complete Rocket.Chat results."""
from pathlib import Path
import json
import sys
import duckdb
from external321b import HERE,check,local

QUERY = """
with msgs as (
 select task_id k,account u,unnest(messages) m,generate_subscripts(messages,1) i from t
), ev as (
 select k,u,i,m.name nm,try_cast(m.content as json) j,
 row_number() over(partition by k,u,m.name order by i) n,
 count(*) over(partition by k,u,m.name) cnt
 from msgs where m.name in ('rocketchat.post_message','rocketchat.channel_history')
), au as (
 select task_id k,account u,action ac,real_ts rt,ts::timestamptz sim,exit_code ex,
 coalesce(args::json->>'channel',args::json->>'room_name') ch,args::json->>'text' txt,
 lead(real_ts) over w nr,lead(ts::timestamptz) over w ns,
 row_number() over(partition by task_id,account,service,action order by real_ts) n,
 count(*) over(partition by task_id,account,service,action) cnt,service
 from a window w as(partition by task_id,account order by real_ts)
), links as (
 select ev.*,au.rt,au.sim,au.ex,au.ch,au.txt,au.nr,au.ns from ev join au
 on au.k=ev.k and au.u=ev.u and au.n=ev.n and au.cnt=ev.cnt and
 au.service='rocketchat' and ev.nm='rocketchat.'||au.ac
), publication as (
 select *,j->'message' msg from links where nm='rocketchat.post_message' and
 (j->>'success')='true' and ex=0
), history as (
 select *,unnest(try_cast(j as json[])) msg from links where nm='rocketchat.channel_history' and ex=0
), pairs as (
 select p.msg->>'_id' mid,h.rt hr,p.rt pr,p.nr nr,h.sim hs,p.sim ps,p.ns ns,
 abs(epoch((p.msg->>'ts')::timestamptz-(h.msg->>'ts')::timestamptz)) dt,
 p.ch=h.ch and p.txt=(p.msg->>'msg') and p.sim=(p.msg->>'ts')::timestamptz strict_log
 from publication p join history h on (p.msg->>'_id')=(h.msg->>'_id') and
 (p.msg->>'rid')=(h.msg->>'rid') and (p.msg->>'msg')=(h.msg->>'msg') and
 (p.msg->'u'->>'username')=(h.msg->'u'->>'username') and
 (p.msg->'u'->>'username')=p.u and p.k!=h.k and p.u!=h.u
)
select count(*) events,count(distinct mid) posts,countif(dt=0) same_time,min(dt) min_gap_s,
 max(dt) max_gap_s,count(distinct mid) filter(where strict_log) aligned,
 count(distinct mid) filter(where strict_log and pr<hr and ps<hs) later,
 count(distinct mid) filter(where strict_log and pr<hr and hr<nr) inside_real,
 count(distinct mid) filter(where strict_log and ps<hs and hs<ns) inside_sim,
 count(distinct mid) filter(where strict_log and pr<hr and hr<nr and ps<hs and hs<ns) inside_both
 from pairs
"""


def run(root):
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        for name,part in [('t','transcripts'),('a','audit')]:
            db.read_parquet(list(local(root,'gpt53',part))).create_view(name)
        cur = db.execute(QUERY)
        result = dict(zip([x[0] for x in cur.description],cur.fetchone(),strict=True))
    output = HERE/'times321b.json'
    if output.exists():
        check(json.loads(output.read_bytes())==result)
    else:
        output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf8')
    print(result)


if __name__=='__main__':
    run(Path(sys.argv[1]))
