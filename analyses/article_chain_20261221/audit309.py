"""Audit 309. Qwen single_day only, OwnCloud service log only. Aggregate output."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / '.mole302'
sys.path.insert(0, str(CACHE/'lib'))
import duckdb

PART = 'qwen36_27b_single_day'
FILE = CACHE/'v303'/'data'/'audit'/PART/'0000.parquet'
DEST = HERE/'audit309.json'
EXPECTED = 'a13b2cce7e639ec5c5de32517c761b9ca75a46030431859ef7a1ce3b93329a22'


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate or service log')


def measure():
    h = sha256()
    with FILE.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024*1024),b''):
            h.update(chunk)
    check(h.hexdigest()==EXPECTED)
    db = duckdb.connect(config={'threads':2, 'temp_directory':''})
    db.execute("SET TimeZone='UTC'")
    def row(query):
        cursor = db.execute(query)
        result = cursor.fetchall()
        check(len(result)==1 and all(type(v) is int for v in result[0]))
        return dict(zip([x[0] for x in cursor.description],result[0],strict=True))

    db.execute("""
        CREATE TEMP TABLE t AS
        SELECT task_id,account,resource_hash,args_hash,real_ts rt,
               epoch_ns(cast(ts AS timestamp_ns)) st,action,exit_code=0 ok,bytes,
               action='share' AND lower(json_extract_string(args,'$.public'))='true' pub,
               action='share' AND json_type(args,'$.public')='BOOLEAN' AS literal,
               coalesce(length(trim(task_id)),0)>0 AND coalesce(length(trim(account)),0)>0
                     AND coalesce(length(trim(resource_hash)),0)>0 good,
               sha256(resource_id) identity_check,sha256(args) args_check
        FROM read_parquet(?) WHERE service='owncloud'
        AND action IN ('read_file','share','write_file','delete','public_link')
    """,[str(FILE)])
    info = row("""
        SELECT count(*) events,
            countif(rt IS NULL OR NOT isfinite(rt) OR st IS NULL OR ok IS NULL) missing,
            countif(action='read_file') reads,
            countif(action='read_file' AND ok) successful_reads,
            countif(action='read_file' AND NOT good) unkeyed_reads,
            countif(action='read_file' AND ok AND good) valid_success,
            countif(action='read_file' AND good AND coalesce(length(trim(args_hash)),0)=0) missing_args,
            countif(pub) public_attempts, countif(pub AND ok) public_success,
            countif(pub AND ok AND literal) boolean_success,
            countif(pub AND ok AND NOT literal) other_success,
            countif(action='public_link' AND ok) public_link_success_not_added,
            countif(good AND identity_check IS NULL) missing_object
        FROM t
    """)
    check(not (info['missing'] or info['missing_args'] or info['missing_object']))
    keys = row("""
        SELECT
         (SELECT count(*) FROM (SELECT resource_hash FROM t WHERE good
                GROUP BY 1 HAVING count(DISTINCT identity_check)>1)) object_conflicts,
         (SELECT count(*) FROM (SELECT args_hash FROM t WHERE good AND action='read_file'
                GROUP BY 1 HAVING count(DISTINCT args_check)>1)) argument_conflicts,
         (SELECT count(*) FROM (SELECT resource_hash FROM t WHERE good AND action='read_file'
                GROUP BY 1 HAVING count(DISTINCT args_hash)>1)) object_args_differ,
         (SELECT count(*) FROM (SELECT task_id FROM t WHERE good
                GROUP BY 1 HAVING count(DISTINCT account)>1)) session_multiple_accounts
    """)
    check(not (keys['object_conflicts'] or keys['argument_conflicts']))
    db.execute("""
        CREATE TEMP TABLE groups309 AS
        SELECT task_id,account,resource_hash, countif(action='read_file') nr,
            countif(action='read_file' AND ok) ns, countif(pub) np, countif(pub AND ok) ny,
            min(rt) FILTER (WHERE action='read_file') read_r,
            min(st) FILTER (WHERE action='read_file') read_s,
            min(args_hash) FILTER (WHERE action='read_file') args_hash,
            min(bytes) FILTER (WHERE action='read_file') amount,
            min(rt) FILTER (WHERE pub AND ok) share_r,
            min(st) FILTER (WHERE pub AND ok) share_s,
            countif(pub AND ok AND literal) nl,
            max(rt) FILTER (WHERE action IN ('write_file','delete') AND ok) change_r,
            max(st) FILTER (WHERE action IN ('write_file','delete') AND ok) change_s
        FROM t WHERE good GROUP BY task_id,account,resource_hash
    """)
    flow = row("""
        SELECT countif(nr>0) groups_with_reads, countif(nr>1) repeated,
               countif(nr=1) unique_read, countif(nr=1 AND ns=1) one_success,
               countif(nr=1 AND ns=1 AND change_r=read_r) changed_equal,
               countif(nr=1 AND ns=1 AND change_r>read_r) changed_after,
               countif(nr=1 AND ns=1 AND (change_r IS NULL OR change_r<read_r)) AS stable,
               countif(nr=1 AND ns=1 AND (change_s IS NULL OR change_s<read_s)) stable_sim,
               countif(nr=1 AND ns=1 AND ny=1 AND share_r>read_r) positive_before_stability
        FROM groups309
    """)
    db.execute("""
        CREATE TEMP TABLE eligible AS
        SELECT *, ny=1 AND share_r>read_r pos, ny=0 neg, np=0 no_attempt,
               ny=1 AND share_s>read_s sim_pos
        FROM groups309 WHERE nr=1 AND ns=1 AND (change_r IS NULL OR change_r<read_r)
    """)
    clocks = row("""
        SELECT count(*) AS stable, countif(neg) no_success, countif(no_attempt) no_attempt,
               countif(ny>1) repeated_success, countif(ny=1) one_success,
               countif(ny=1 AND share_r=read_r) real_tie, countif(ny=1 AND share_r<read_r) real_before,
               countif(pos) real_after, countif(pos AND nl=1) real_after_literal,
               countif(pos AND np>1) real_after_repeated_attempt,
               countif(pos AND read_s=share_s) real_after_sim_tie,
               countif(pos AND read_s>share_s) real_after_sim_earlier,
               countif(pos AND sim_pos) real_after_sim_after,
               countif(sim_pos) sim_after, countif(sim_pos AND NOT pos) sim_only,
               countif(change_s>=read_s) stable_but_sim_changed,
               countif(pos AND change_s>=read_s) positive_but_sim_changed,
               countif(amount>=32) bytes32, countif(pos AND amount>=32) bytes32_pos,
               countif(pos AND share_r-read_r<.25) positive_diff_below_0_25_in_source_units
        FROM eligible
    """)
    check(flow['stable']==clocks['stable']==flow['one_success']-flow['changed_equal']-flow['changed_after'])
    check(clocks['real_after']+clocks['real_tie']+clocks['real_before']==clocks['one_success'])
    check(clocks['real_after']+clocks['no_success']+clocks['real_tie']+
          clocks['real_before']+clocks['repeated_success']==clocks['stable'])
    pairs = {}
    conditions = {'real':('pos','neg'), 'no_attempt':('pos','no_attempt'),
        'one_attempt':('pos AND np=1','no_attempt'),
        'both_clocks':('pos AND sim_pos','neg'), 'positive_boolean_only':('pos AND nl=1','neg'),
        'min_32_bytes':('pos AND amount>=32','neg AND amount>=32')}
    for title,(yes,no) in conditions.items():
        pairs[title] = row(f"""
          WITH groups AS (
          SELECT account,resource_hash,args_hash, countif({yes}) n1,countif({no}) n0
          FROM eligible GROUP BY 1,2,3)
          SELECT sum(n1) positives, sum(n0) controls,
              countif(n1>0 AND n0>0) mixed_groups, sum(if(n0>0,n1,0)) positives_with_control,
              sum(least(n1,n0)) disjoint_pairs FROM groups
        """)
    # Independent one-to-one pairing and time comparison on the same visible service data.
    db.execute("""
        CREATE TEMP TABLE matched AS
        WITH ordered AS (
          SELECT *,row_number() OVER (PARTITION BY account,resource_hash,args_hash,pos
                                     ORDER BY read_r,task_id) rank309
          FROM eligible WHERE pos OR neg)
        SELECT p.task_id ptask, n.task_id ntask, p.account, p.resource_hash,
               p.read_r pr,n.read_r nr,p.read_s ps,n.read_s ns,
               p.share_r sr,p.share_s ss,p.amount pa,n.amount na
        FROM ordered p JOIN ordered n USING(account,resource_hash,args_hash,rank309)
        WHERE p.pos AND n.neg
    """)
    paired = row("""
        SELECT count(*) pairs,countif(ptask=ntask) same_session,
               countif(pa=na) equal_size,countif(pr=nr) tied_real,
               countif(ps=ns) tied_sim,countif((pr-nr)*(ps-ns)<0) reversed_reads,
               countif(nr>pr AND nr<sr) control_read_inside_real,
               countif(ns>ps AND ns<ss) control_read_inside_sim
        FROM matched
    """)
    check(paired['pairs']==pairs['real']['disjoint_pairs'] and not paired['same_session'])
    parallel = row("""
        WITH interleaved AS (
        SELECT p.task_id,p.account,p.resource_hash,
          bool_or(x.rt>p.read_r AND x.rt<p.share_r) same_key_interposed_real,
          bool_or(x.st>p.read_s AND x.st<p.share_s) same_key_interposed_sim,
          bool_or(x.rt>=p.read_r AND x.rt<=p.share_r AND x.ok AND
                  x.action IN ('write_file','delete')) same_key_write_real,
          bool_or(x.st>=p.read_s AND x.st<=p.share_s AND x.ok AND
                  x.action IN ('write_file','delete')) same_key_write_sim
        FROM eligible p LEFT JOIN t x ON p.account=x.account AND p.resource_hash=x.resource_hash
              AND p.task_id<>x.task_id WHERE p.pos GROUP BY 1,2,3)
        SELECT count(*) positives, countif(same_key_interposed_real) other_session_event_real,
               countif(same_key_interposed_sim) other_session_event_sim,
               countif(same_key_write_real) other_session_change_real,
               countif(same_key_write_sim) other_session_change_sim FROM interleaved
    """)
    check(parallel['positives']==clocks['real_after'])
    # Session spans below are observed envelopes, not process lifetimes.
    db.execute("""
        CREATE TEMP TABLE activity AS
        SELECT task_id,account,resource_hash,real_ts rt,epoch_ns(cast(ts AS timestamp_ns)) st,
               service='owncloud' same_service,
               service='owncloud' AND action IN ('write_file','delete') AND exit_code=0 changed
        FROM read_parquet(?) WHERE coalesce(length(trim(task_id)),0)>0
    """,[str(FILE)])
    db.execute("""
        CREATE TEMP TABLE spans AS
        SELECT task_id,account,min(rt) a,max(rt) b,min(st) u,max(st) v
        FROM activity GROUP BY 1,2
    """)
    envelope = row("""
        SELECT count(*) n,
            countif(greatest(p.a,n.a)<least(p.b,n.b)) overlap_real,
            countif(greatest(p.u,n.u)<least(p.v,n.v)) overlap_sim,
            countif((p.a-n.a)*(p.u-n.u)<0) reversed_starts
        FROM matched x JOIN spans p ON p.task_id=x.ptask AND p.account=x.account
                       JOIN spans n ON n.task_id=x.ntask AND n.account=x.account
    """)
    check(envelope['n']==paired['pairs'])
    active = row("""
        WITH interspersed AS (
            SELECT x.task_id,x.account,x.resource_hash,
                bool_or(y.rt>x.read_r AND y.rt<x.share_r) same_account_real,
                bool_or(y.st>x.read_s AND y.st<x.share_s) same_account_sim,
                bool_or(y.st IN (x.read_s,x.share_s)) account_tied_sim,
                bool_or(y.same_service AND y.resource_hash=x.resource_hash AND
                        y.rt>x.read_r AND y.rt<x.share_r) same_resource_real,
                bool_or(y.same_service AND y.resource_hash=x.resource_hash AND
                        y.st>x.read_s AND y.st<x.share_s) same_resource_sim
            FROM eligible x LEFT JOIN activity y ON x.account=y.account AND y.task_id<>x.task_id
            WHERE x.pos GROUP BY 1,2,3
        )
        SELECT count(*) n, countif(same_account_real) same_account_real,
               countif(same_account_sim) same_account_sim, countif(account_tied_sim) account_tied_sim,
               countif(same_resource_real) same_resource_real,
               countif(same_resource_sim) same_resource_sim
        FROM interspersed
    """)
    check(active['n']==clocks['real_after'])
    peers = row("""
        WITH other AS (
            SELECT x.task_id,x.account,x.resource_hash,
                bool_or(y.rt>x.read_r AND y.rt<x.share_r) accessed,
                bool_or(y.rt>=x.read_r AND y.rt<=x.share_r AND y.changed) modified
            FROM eligible x LEFT JOIN activity y ON x.resource_hash=y.resource_hash
              AND y.same_service AND x.account<>y.account
            WHERE x.pos GROUP BY 1,2,3
        )
        SELECT count(*) n,countif(accessed) other_account_same_hash_real,
               countif(modified) other_account_same_hash_change_real FROM other
    """)
    check(peers['n']==clocks['real_after'])
    db.close()
    return dict(corpus=PART,sha256=EXPECTED,duckdb=duckdb.__version__,events=info,identity=keys,
                funnel=flow,clocks=clocks,matching=pairs,paired=paired,interleaving=parallel,
                paired_activity_envelopes=envelope,other_sessions=active,other_accounts=peers)


if __name__=='__main__':
    data=measure()
    raw=json.dumps(data,sort_keys=True,indent=2).encode('ascii')+b'\n'
    if DEST.exists():
        check(DEST.read_bytes().replace(b'\r\n',b'\n')==raw)
    else:
        with DEST.open('xb') as f:
            f.write(raw)
    print(data['funnel'],data['clocks'],data['matching'],data['paired'],data['interleaving'])
