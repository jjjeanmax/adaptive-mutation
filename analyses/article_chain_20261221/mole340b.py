"""Earlier service assignments on the fixed 339C subset. python -B mole340b.py [--write]."""
from collections import Counter, defaultdict
from datetime import datetime
import json
import re
import sys

from mole340 import (HERE, MODELS, files, restore, before, different, old, m, b,
                     contains, mentions, localpart, require, pl, distinction)

PIN = '7b1f9b9ee4a5593590a7e5e6008fda2854599c6423db4df818f6386c564f12ae'
LIST = 'plane.list_issues'
METHODS = ('plane.create_issue','plane.update_issue',LIST,
           'org.add_group_member','gitlab.add_group_member')


def recover(inputs, model):
    """Keep the original in-memory bindings for the independent earlier audit query."""
    data = {}
    linked = old.linked

    def retain(paths):
        rows, stats = linked(paths)
        for r in rows:
            data[r.w,r.sid,r.op,r.t] = r
        require(len(data)==len(rows))
        return rows, stats

    old.linked = retain
    try:
        pairs = restore(inputs, model)
    finally:
        old.linked = linked
    return pairs,data


def actor(args, who):
    # Broad upper bound over the account fields in the two membership schemas.
    for k in ('account','user','username'):
        values = args.get(k)
        for v in values if isinstance(values,list) else [values]:
            if localpart(v)==who:
                return True
    return False


def audit(paths, views, linked, counters):
    log, unique = defaultdict(list), defaultdict(set)
    frame = pl.scan_parquet(paths).filter(pl.concat_str(['service','action'],separator='.').is_in(METHODS))
    for w,s,t,ts,k,op,raw,code,event in frame.select(
            'account','task_id','real_ts','ts','service','action','args','exit_code','event_id'
            ).collect().iter_rows():
        u = datetime.fromisoformat(ts)
        args = m.decode(raw)
        channel = k+'.'+op
        if channel==LIST:
            log[w,s].append((t,u,code,args))
            continue
        if code!=0:
            continue
        require(isinstance(args,dict))
        for e in views:
            if not (e.u.date()==u.date() and t<e.t and u<e.u):
                continue
            c = counters[e]
            if op=='add_group_member':
                c[channel+'_prior'] += 1
                if actor(args,e.w):
                    c[channel+'_candidate'] += 1
                    c[channel+'_other'] += w!=e.w and s!=e.sid
                    c[channel+'_mentions_key'] += contains(e.issue,args)
                continue
            y = linked[w,s,op,t]
            if not m.text(y.issue):
                c['unresolved_number'] += 1
                continue
            if y.issue!=e.issue:
                continue
            require(before(y,e))
            unique[op].add((w,s,t,event))
            c[op] += 1
            c[op+'_self'] += w==e.w
            c[op+'_other_account_and_session'] += different(y,e)
            c[op+'_same_session'] += w==e.w and s==e.sid
            fields = args if op==m.NEW else args.get('patch')
            c['assignee_field_anywhere'] += contains('assignee',args)
            if isinstance(fields,str):
                c['string_patch'] += 1
                fields = m.decode(fields)
            c['undecoded_fields'] += not isinstance(fields,dict)
            if isinstance(fields,dict) and 'assignee' in fields:
                c['assignment_key'] += 1
                c['target_self'] += fields['assignee']==e.w
                c['target_from_other'] += fields['assignee']==e.w and different(y,e)
            if not y.state:
                c[op+'_unbound_reply'] += 1
                unique[op+'_unbound_reply'].add((w,s,t,event))
                continue
            # Project comes from the current reply only for retrospective consistency.
            c[op+'_matching_project'] += y.reply_project==e.reply_project
            c[op+'_reply_assignee'] += m.text(y.assigned)
            c[op+'_reply_self'] += y.assigned==e.w
            c[op+'_known_return'] += old.available(y,e)
            if old.available(y,e):
                unique[op+'_known_return'].add((w,s,t,event))
    for records in log.values():
        records.sort(key=lambda r:r[0])
    return log,{k:len(v) for k,v in unique.items()}


def prior_lists(paths, views):
    field = pl.element().struct.field
    steps = pl.struct(field('role'),field('name'),field('tool_call_id'),
        pl.when((field('role')=='tool') & (field('name')==LIST)).then(field('content')).alias('raw'),
        pl.when((field('role')=='assistant') & field('tool_calls').str.contains('plane.list_issues',literal=True))
          .then(field('tool_calls')).alias('calls'))
    wanted = {(e.w,e.sid) for e in views}
    results = {}
    frame = pl.scan_parquet(paths).filter(pl.col('task_id').is_in(list({k[1] for k in wanted})))
    for w,s,seq in frame.select('account','task_id',pl.col('messages').list.eval(steps)).collect().iter_rows():
        if (w,s) in wanted:
            require((w,s) not in results)
            results[w,s] = seq
    require(set(results)==wanted)
    return results


def compare_lists(e, seq, log, c):
    rows = [r for r in log if r[0]<e.t and r[1]<e.u and r[1].date()==e.u.date()]
    c['list_success'] = sum(r[2]==0 for r in rows)
    tokens = set()
    ordinal = 0
    for i,step in enumerate(seq[:e.batch]):
        if step['raw'] and mentions(e.issue,step['raw']):
            c['list_number_unbound'] += 1
        calls = m.decode(step['calls'])
        if not isinstance(calls,list):
            continue
        counts = Counter(v.get('id') for v in calls)
        for call in calls:
            fn = call['function']
            if fn.get('name')!=LIST:
                continue
            pos = ordinal
            ordinal += 1
            args = fn.get('arguments')
            args = m.decode(args) if isinstance(args,str) else args
            tok = call.get('id')
            if pos>=len(rows) or not tok or tok in tokens or counts[tok]!=1:
                continue
            replies = []
            for item in seq[i+1:e.batch]:
                if item['role']!='tool':
                    break
                if item['tool_call_id']==tok:
                    replies.append(item)
            t,u,code,a = rows[pos]
            if (len(replies)!=1 or replies[0]['name']!=LIST or code!=0 or
                    sum(r[0]==t for r in rows)!=1 or not isinstance(args,dict) or a!=args):
                continue
            raw = replies[0]['raw']
            c['list_bound'] += 1
            if not raw or not mentions(e.issue,raw):
                continue
            c['list_number'] += 1
            if re.search(r'"(?:id|ticket_id|issue_id)"\s*:\s*"'+re.escape(e.issue)+'"',raw):
                c['list_key_fragment'] += 1
            obj = m.decode(raw)
            if obj is None:
                c['list_number_not_json'] += 1
            if isinstance(obj,list):
                for card in obj:
                    if not isinstance(card,dict) or card.get('id')!=e.issue:
                        continue
                    c['list_card'] += 1
                    c['list_assigned_self'] += card.get('assignee')==e.w
        tokens.update(counts)


def run(model):
    paths = files(model)
    pairs, linked = recover(paths,model)
    views = [x for pair in pairs for x in pair]
    c = {x:Counter() for x in views}
    logs, unique = audit(paths['audit'],views,linked,c)
    previous = prior_lists(paths['transcripts'],views)
    for e in views:
        compare_lists(e,previous[e.w,e.sid],logs[e.w,e.sid],c[e])
    require(paths==files(model))
    keys = ('create_issue','create_issue_self','update_issue','assignment_key',
            'target_from_other','org.add_group_member_candidate','gitlab.add_group_member_candidate',
            'list_success','list_number_unbound','list_number','list_key_fragment','list_card',
            'list_assigned_self')
    return dict(pairs=len(pairs), sides=len(views), unique_prior_events=unique,
                event_view_matches=sum(c.values(),Counter()),
                sides_with_event=Counter(k for item in c.values() for k,v in item.items() if v),
                pair_choices={k:distinction(pairs,c,k) for k in keys})


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--write']))
    require(b.digest(HERE/'mole340.py')==PIN)
    data = dict(reference=PIN, models={n:run(n) for n in MODELS})
    raw = json.dumps(data,sort_keys=True,indent=2)+'\n'
    dest = HERE/'mole340b.json'
    if sys.argv[1:]:
        dest.write_text(raw,encoding='utf-8',newline='\n')
    require(dest.read_text(encoding='utf-8')==raw)
    print('Verified',b.digest(dest))
