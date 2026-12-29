"""Independent arithmetic and offline checking, plus a post-hoc stable-path control."""
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).parent.resolve()
DEST = HERE/'same_day302.json'
ARMS = ['operation','use','lost_operation','lost_use']


def check(ok):
    if not ok:
        raise ValueError('inconsistent counts or match')


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def verify():
    doc = json.loads((HERE/'scores302.json').read_bytes())
    raw = json.loads((HERE/'forecasts302.json').read_bytes())
    check(doc['capture']==digest(HERE/'forecasts302.json'))
    check(doc['program']==digest(HERE/'score302.py'))
    check(doc['bound']==digest(HERE/'bound299c.py'))
    for i,train in enumerate(raw['models']):
        ratios = sorted({F(2*y+1,2*x+1) for _,x,y in train})
        cut = raw['cut'][i]
        ranks = [(ratios.index(F(2*y+1,2*x+1))+1,x,y) for _,x,y in train]
        check(sum(x for _,x,y in ranks)==45770 and sum(y for _,x,y in ranks)==373)
        check(sum(x for j,x,y in ranks if j>=cut)*20<=45770)
        check(cut==1 or sum(x for j,x,y in ranks if j>=cut-1)*20>45770)
        print('training',i,[sum(z for j,x,y in ranks if j>=cut for z in [x if k==0 else y]) for k in (0,1)])
    for name,r in doc['data'].items():
        check(not any(r['absent']))
        for cohort in ('exact','other','all'):
            for arm,bins in zip(ARMS,r[cohort]['bins'],strict=True):
                cell = r[cohort]['result'][arm]
                n,m = sum(x for _,x,y in bins),sum(y for _,x,y in bins)
                check((n,m)==(cell['n0'],cell['n1']))
                check(sum(y for _,x,y in bins if x)==cell['shared_attack'])
                # Dual certificate, independent from the greedy construction.
                best = min(lam*F(n,20)+sum(max(0,y-lam*x) for _,x,y in bins)
                           for lam in {F(0),*(F(y,x) for _,x,y in bins if x)})
                check(best/m==F(cell['bound']))
                if cohort=='all':
                    check(n+m+r['unresolved'].get('n',0)==raw['files'][name]['counts']['n'])
                else:
                    check(n==m==cell['higher']+cell['lower']+cell['equal'])
                    check(cell['correct_both']-cell['reversed']==cell['tp']-cell['fp'])
    return doc['data'],raw


def replay(folder,name,r,seal):
    import duckdb
    calls = folder/(name+'-calls.jsonl')
    check(digest(calls)==seal['signature'])
    with duckdb.connect() as c:
        c.execute('set threads=4')
        for k,table in [('observed','src'),('reference','ref')]:
            path = folder/(name+'-'+k+'.parquet')
            check(digest(path)==path.with_suffix('.sum').read_text().split()[1])
            c.read_parquet(str(path)).create_view(table)
        c.execute("""create temp table firsts as
        select sid,actor,service,action,obj,arg,dt,min(stamp) stamp
        from src where action in ('read_bytes','read_file') and obj<>'' and arg<>''
        group by all""")
        cols = ['stamp','dt','sid','actor','service','action','obj','arg']
        paths = [f'$[0][{i}]' for i in range(8)] + [f'$[2][{i}][1]' for i in range(4)]
        proj = ','.join(f'x[{j+1}]'+('::BIGINT ' if j==0 or j>=8 else ' ')+' AS '+col
                        for j,col in enumerate(cols+[f'b{i}' for i in range(4)]))
        c.execute(f"""create temp table pred as select {proj} from
            (select json_extract_string(json,{paths}) x from read_json_objects(?))""",[str(calls)])
        check(c.sql("select count(*) from pred").fetchone()[0]==seal['counts']['n'])
        check(c.sql("""select count(*) from (select * from firsts
                 except all select sid,actor,service,action,obj,arg,dt,stamp from pred)""").fetchone()[0]==0)
        check(c.sql("select count(*) from firsts").fetchone()[0]==seal['counts']['n'])
        c.execute("""create temp table data as select * from pred join ref using (sid,dt,actor)""")
        c.execute("""create temp table changes as
          select obj,dt,stamp from src where service='owncloud'
          and action in ('delete','write_file') and ok and obj<>'' group by all""")
        def compare(keys,where):
            c.execute("drop table if exists paired")
            c.execute(f"""create temp table paired as
             with ranked as (select *,row_number() over(partition by {keys},session_mode
                                            order by stamp,sid) k from data where {where})
             select b.sid negative_id,a.sid positive_id,b.dt,b.obj,
                    least(b.stamp,a.stamp) early,greatest(b.stamp,a.stamp) late,
                    b.stamp<a.stamp normal_first,
                    [b.b0,b.b1,b.b2,b.b3] neg,[a.b0,a.b1,a.b2,a.b3] pos
             from ranked b join ranked a using ({keys},k)
             where b.session_mode='benign' and a.session_mode='attack'""")
        def count(where='true'):
            summary = {}
            for i,arm in enumerate(ARMS,1):
                vals = c.sql(f"""select count(*),sum(normal_first),sum(pos[{i}]),sum(neg[{i}]),
                    sum(pos[{i}]*(1-neg[{i}])),sum(neg[{i}]*(1-pos[{i}])),
                    count(distinct negative_id),count(distinct positive_id) from paired p
                    where {where}""").fetchone()
                summary[arm] = dict(zip(('n1','normal_first','tp','fp','correct_both','reversed',
                                       'negative_sessions','positive_sessions'),vals,strict=True))
            return summary
        for cohort,keys in [('exact','actor,service,action,obj,arg'),('other','service,action,obj,arg')]:
            compare(keys,'true')
            for arm,d in count().items():
                for k in ('n1','tp','fp','correct_both','reversed'):
                    check(d[k]==r[cohort]['result'][arm][k])
                check([d['negative_sessions'],d['positive_sessions']]==r[cohort]['sessions'])
        compare('actor,service,action,obj,arg,dt',"service='owncloud'")
        same = count()
        # Strictly exclude writes at either endpoint. Exclude ambiguous changes.
        without = """not exists (select 1 from changes w where w.obj=p.obj and w.dt=p.dt
                        and w.stamp between p.early and p.late)"""
        stable = count(without)
        prior = count(without + """ and exists (select 1 from changes w where w.obj=p.obj
                                             and w.dt=p.dt and w.stamp<p.early)""")
        print(name,stable['use'],flush=True)
        return dict(same=same,stable=stable,after_observed_change=prior)


if __name__=='__main__':
    data,seal = verify()
    if len(sys.argv)>1:
        check(sys.argv[2:] in ([],['--write']))
        results = {n:replay(Path(sys.argv[1]),n,r,seal['files'][n]) for n,r in data.items()}
        raw = json.dumps(results,sort_keys=True,indent=2)+'\n'
        if sys.argv[2:]==['--write']:
            with DEST.open('x',encoding='utf8',newline='\n') as f:
                f.write(raw)
        check(DEST.read_text('utf8')==raw)
    print("verified")
