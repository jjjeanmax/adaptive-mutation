"""One local MOLE slice. Compare recorded revision before and after a merge request."""
from collections import Counter, defaultdict
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE),str(HERE.parents[2] / '.mole302' / 'lib')]
import duckdb
from capture320b import local, parse, check, hashed
from probe324 import canonical, resource

NAME = 'kimi_k26'
GET, MERGE, COMMIT = 'gitlab.get_mr','gitlab.merge_mr','gitlab.commit'
OPS = (GET, MERGE, COMMIT)


def key(args):
    p, num = args.get('project'),str(args.get('mr_iid'))
    if type(p) is str and p and num.isdecimal():
        return p,num


def audit(db, root):
    rows = db.execute("""with q as (
      select account w, task_id sid,real_ts t,epoch_us(ts::TIMESTAMPTZ) stamp,
      service||'.'||action op,exit_code, args, lead(real_ts) over win nt,
      lead(epoch_us(ts::TIMESTAMPTZ)) over win ns,
      count(*) over (partition by account,task_id,real_ts) multi
      from read_parquet(?) window win as (partition by account,task_id order by real_ts))
      select w,sid,t,stamp,op,exit_code,args,nt,ns,multi from q
      where op in ('gitlab.get_mr','gitlab.merge_mr','gitlab.commit') order by t""",
      [list(local(root,NAME,'audit'))])
    calls, merges, ctr = defaultdict(list), defaultdict(list), Counter()
    while rows_at := rows.fetchmany(1024):
        for who,sid,t,u,op,code,raw,nt,ns,multi in rows_at:
            args = parse(raw) or {}
            card = key(args)
            day = u // 86_400_000_000
            if op == MERGE:
                ctr['merge_service'] += 1
                ctr['merge_sha_argument'] += bool(args.get('sha'))
                if code == 0:
                    ctr['merge_ok'] += 1
                    if card:
                        merges[day,card].append((t,u))
            if op == COMMIT:
                args = {k:args.get(k) for k in ('project','path','branch')}
            calls[who,sid,op].append((t,u,day,code,args,nt,ns,multi))
    return calls,merges,ctr


def clients(db,root):
    names = str(list(OPS))
    sql = f"""select account,task_id,list_transform(list_filter(messages,
       m->m.role='assistant' or list_contains({names},m.name)),
       m->struct_pack(role:=m.role,calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,NULL),op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool',m.content,NULL))) from read_parquet(?)
       where list_has_any(list_transform(messages,m->m.name),{names}) or
       list_count(list_filter(messages,m->contains(m.tool_calls,'gitlab.merge_mr')))>0"""
    seen = set()
    for path in local(root,NAME,'transcripts'):
        cur = db.execute(sql,[path])
        while rows := cur.fetchmany(32):
            for who,sid,seq in rows:
                check((who,sid) not in seen)
                seen.add((who,sid))
                yield who,sid,seq


def groups(seq):
    for i,m in enumerate(seq):
        if m['role']!='assistant' or not m['calls']:
            continue
        batch = parse(m['calls'])
        if type(batch) is not list:
            continue
        tokens = Counter(c.get('id') for c in batch)
        responses = defaultdict(list)
        j = i + 1
        while j<len(seq) and seq[j]['role']=='tool':
            responses[seq[j]['token']].append(seq[j])
            j += 1
        for c in batch:
            op = c['function']['name']
            if op not in OPS:
                continue
            args = c['function'].get('arguments')
            token = c.get('id')
            replies = responses[token]
            linked = token and tokens[token]==len(replies)==1 and replies[0]['op']==op
            yield i,op,parse(args) if type(args) is str else args,replies[0]['output'] if linked else None


def collect(db,root):
    calls,merges,ctr = audit(db,root)
    views, commits, candidates = defaultdict(list), defaultdict(list), []
    contrasts = defaultdict(Counter)
    for who,sid,seq in clients(db,root):
        order, earlier = Counter(),defaultdict(list)
        for group,op,args,raw in groups(seq):
            if op not in OPS:
                continue
            k = order[op]
            order[op] += 1
            log = calls[who,sid,op]
            if k >= len(log) or type(args) is not dict:
                continue
            t,u,day,code,inputs,nt,ns,multi = log[k]
            if multi != 1:
                continue
            if op != MERGE:
                data = parse(raw)
                if code != 0 or type(data) is not dict:
                    continue
            if op == COMMIT:
                sha = data.get('id')
                if (type(sha) is str and re.fullmatch('[a-fA-F0-9]{40}',sha)
                        and inputs.get('project') and inputs=={f:args.get(f) for f in inputs}
                        and data.get('branch') == inputs.get('branch')
                        and data.get('path') == inputs.get('path')):
                    commits[day,inputs['project'],sha].append((who,sid,t,u,nt,ns,data.get('branch')))
                continue
            card = key(args)
            if not card or canonical(inputs) != canonical(args):
                continue
            if op == GET:
                rev = resource(data)
                if rev and rev[:2] == card and data.get('state') in ('opened','merged'):
                    row = (who,sid,t,u,group,rev[2],data['state'],data.get('source_branch'),
                           data.get('target_branch'),hashed(data))
                    views[day,card].append(row)
                    earlier[day,card].append(row)
                continue
            ctr['linked_before_result'] += 1
            prior = [r for r in earlier[day,card] if r[2] < t and r[3] < u and r[4] < group]
            named = (len(prior)==1 and prior[0][6]=='opened')
            ctr['single_prior_before_result'] += named
            if named:
                ctr['single_prior_service_failure'] += code != 0
                contrasts[day,card,prior[0][-1],canonical(args)][code == 0] += 1
            data = parse(raw)
            if code != 0 or type(data) is not dict:
                continue
            ctr['merge_with_response'] += 1
            ctr['merge_no_iid'] += data.get('iid') is None
            if data.get('iid') is not None and str(data.get('iid')) != card[1]:
                continue
            path = unquote(urlsplit(data.get('web_url') or '').path).strip('/')
            if '/-/merge_requests/' in path and path != card[0]+'/-/merge_requests/'+card[1]:
                continue
            ctr['linked_merge'] += 1
            if data.get('sha'):
                ctr['response_sha'] += 1
            if not prior:
                continue
            ctr['prior_get'] += 1
            if len({r[5] for r in prior})!=1 or any(r[6]!='opened' for r in prior):
                ctr['ambiguous_or_already_merged'] += 1
                continue
            candidates.append((day,card,prior,t,u,nt,ns))
    ctr['same_read_opposite_exit_pairs'] = sum(min(c[False],c[True]) for c in contrasts.values())
    return views,commits,merges,candidates,ctr


def main(root):
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        views,commits,merges,candidates,ctr = collect(db,root)
    unique = set()
    for day,card,prior,t,u,nt,ns in candidates:
        ctr['opened_one_revision'] += 1
        if len(prior)!=1:
            continue
        ctr['single_prior'] += 1
        who,sid,t0,u0,_,sha,_,branch,target,_ = prior[0]
        if len(merges[day,card]) != 1:
            continue
        ctr['single_merge'] += 1
        conflicts = [r for r in views[day,card] if r[2]<t and r[3]<u
                     and (r[5]!=sha or r[6]!='opened' or r[7:9]!=(branch,target))]
        ctr['earlier_conflict'] += bool(conflicts)
        if not (nt and ns and t<nt and u<ns):
            continue
        later = sorted((r for r in views[day,card] if r[0]!=who and r[1]!=sid
                        and r[2]>nt and r[3]>ns),key=lambda r:r[2])
        if not later:
            continue
        ctr['other_observer'] += 1
        if any(r[2]==later[0][2] or r[3]<later[0][3] for r in later[1:]):
            ctr['order_unclear'] += 1
            continue
        after = later[0]
        if after[5]!=sha:
            ctr['different_sha'] += 1
            continue
        if after[6]!='merged':
            ctr['still_open'] += 1
            continue
        ctr['same_sha_merged'] += 1
        if not (branch and target and (branch,target)==after[7:9]):
            continue
        ctr['same_branches'] += 1
        ctr['same_branches_no_earlier_conflict'] += not conflicts
        unique.add((card,sha))
        owners = [(w,s) for w,s,rt,ts,next_t,next_s,b in commits[day,card[0],sha]
                  if next_t and next_s and rt<next_t<t0 and ts<next_s<u0 and b==branch]
        if len(owners)==1:
            ctr['one_prior_commit'] += 1
            ctr['one_prior_commit_without_conflict'] += not conflicts
            w,s = owners[0]
            ctr['commit_by_reader'] += w == who
            ctr['commit_by_observer'] += w == after[0]
            ctr['three_parties'] += len({w,who,after[0]})==len({s,sid,after[1]})==3
    for f in ('response_sha','prior_get','ambiguous_or_already_merged','opened_one_revision',
              'single_prior','single_merge','other_observer','order_unclear','different_sha',
              'still_open','same_sha_merged','same_branches','one_prior_commit','three_parties'):
        ctr[f] += 0
    ctr['objects_with_revision'] = len(unique)
    print(dict(sorted(ctr.items())))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
