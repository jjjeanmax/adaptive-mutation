"""Reproduce the 339C subset and check channel coverage. python -B mole340.py [--write]."""
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import file_digest
import json
import re
import sys

import plane339c as old
from plane339c import before, different, available, in_window, require, m, b

HERE = m.HERE
PLAN = 'b2484e086ca6f34681c6dfc8fe15f8a8f0521081babdb465bec0d10912bef3dc'
REFERENCE = '76d027796295fce2b2998aebd5b70459e604b3fd00f2806c072f18ecf8860943'
CODE = 'abf775237a84054bc2dcc0520b4e9ed752ec441d4f04945002ebe0155a6e648c'
MODELS = {'deepseek_v4_flash_single_day':4, 'qwen36_27b_single_day':3}
GETS = ('email.read_inbox','email.find_emails','rocketchat.im_history')
SEND = ('email.send_email','email.reply_email','email.forward_email',
        'rocketchat.send_direct_message')
pl = m.pl
sys.path.insert(0,str(m.MANIFEST.parents[2]))
from phase_mail_arguments import equivalent_mail_arguments

REQUEST = re.compile(r'\b(please|can you|could you|would you|kindly)\b',re.I)
ACTION = re.compile(r'\b(transition|move|change the state|change the status|mark|close|reopen|resolve)\b',re.I)


def files(model):
    b.check_code()
    require(b.digest(HERE/'PLAN340M.md') == PLAN and b.digest(HERE/'full339c.json') == REFERENCE)
    require(b.digest(HERE/'plane339c.py') == CODE and b.digest(m.MANIFEST) == b.MANIFEST)
    src = json.loads(m.MANIFEST.read_bytes())['files'][model]
    inputs = defaultdict(list)
    for channel in ('audit','transcripts'):
        for info in src[channel]:
            p = (m.ROOT / info['path']).resolve(strict=True)
            require(p.is_relative_to(m.ROOT) and p.stat().st_size==info['bytes'])
            with p.open('rb') as f:
                require(file_digest(f,'sha256').hexdigest() == info['sha256'])
            inputs[channel].append(p)
    return inputs


def restore(inputs, model):
    """Capture only the winning two reads, at the exact eligibility gate of 339C."""
    data, stats = old.linked(inputs)
    saved = []
    gate = old.matched

    def trace(rows, action, readers, edits, unknown):
        prior = rows['full']
        gate(rows, action, readers, edits, unknown)
        if rows['full'] == prior:
            return
        eligible = [r for r in readers if available(r,action) and
                    not any(in_window(z,r,action) for z in edits+unknown)]
        candidates = [(r,t) for r in eligible for t in eligible
            if (r.w,r.sid)==(action.w,action.sid) and different(t,action)
            and r.content==t.content and r.query==t.query
            and r.state!=action.desired and r.reply_project==action.reply_project]
        r,t = max(candidates,key=lambda pair: (min(x.t for x in pair),pair[0].t,pair[1].t))
        require(r.complete==t.complete and r.issue==t.issue==action.issue)
        saved.append((r,t))

    old.matched = trace
    try:
        result, _ = old.compare(data)
    finally:
        old.matched = gate
    reference = json.loads((HERE/'full339c.json').read_bytes())['models'][model]
    require(stats==reference['inputs'] and result==reference['corrected'])
    require(len(saved)==MODELS[model])
    return saved


def contains(key, obj):
    """Include escaped JSON strings and metadata to avoid missing a possible literal mention."""
    if isinstance(obj,str):
        return key.casefold() in obj.casefold()
    if isinstance(obj,list):
        return any(contains(key,x) for x in obj)
    if isinstance(obj,dict):
        return any(contains(key,k) or contains(key,v) for k,v in obj.items())
    return False


def tools(inputs,wanted):
    # Keep positions of all messages, but read only tool responses from communication channels.
    field = pl.element().struct.field
    service = field('name').str.starts_with('email.') | field('name').str.starts_with('rocketchat.')
    content = pl.when(service & (field('role')=='tool')).then(field('content')).alias('content')
    batch = pl.when((field('role')=='assistant') & field('tool_calls').str.contains(
        r'"name"\s*:\s*"(?:email\.|rocketchat\.|plane\.get_issue")')).then(field('tool_calls')).alias('calls')
    item = pl.struct(field('role'),field('name'),field('tool_call_id'),content,batch)
    frame = pl.scan_parquet(inputs['transcripts']).filter(
        pl.col('task_id').is_in(list({k[1] for k in wanted})))
    result = {}
    for w,s,seq in frame.select('account','task_id',pl.col('messages').list.eval(item)).collect().iter_rows():
        if (w,s) in wanted:
            require((w,s) not in result)
            result[w,s] = seq
    require(set(result)==wanted)
    return result


def audit_reads(inputs, wanted):
    log = defaultdict(list)
    frame = pl.scan_parquet(inputs['audit']).filter(
        pl.col('task_id').is_in(list({k[1] for k in wanted})) &
        pl.concat_str(['service','action'],separator='.').is_in(GETS))
    for w,s,t,ts,raw,code,service,method in frame.select(
            'account','task_id','real_ts','ts','args','exit_code','service','action').collect().iter_rows():
        log[w,s,service+'.'+method].append((t,datetime.fromisoformat(ts),m.decode(raw),code))
    for rec in log.values():
        rec.sort(key=lambda r:r[0])
    return log


def localpart(value):
    if m.text(value) and re.fullmatch(r'[\w.-]+(@[\w.-]+)?',value,re.ASCII):
        return value.split('@')[0]


def mentions(key, body):
    return re.search(r'(?<![\w-])'+re.escape(key)+r'(?![\w-])',body) is not None


def check_mail(view, entry, request, method, data, counts):
    t,u,logged,code = entry
    require(method=='email.read_inbox')  # Fail on a different candidate set.
    if code != 0 or not (t<view.t and u<view.u and u.date()==view.u.date()):
        return
    counts['receipt_ordered'] += 1
    if not isinstance(data,list):
        counts['not_decoded_list'] += 1
        return
    counts['list_returned'] += 1
    for row in data:
        if not isinstance(row,dict) or not contains(view.issue,row):
            continue
        counts['letters_with_substring'] += 1
        parts = [row.get(k) for k in ('subject','body') if m.text(row.get(k))]
        if not any(mentions(view.issue,s) for s in parts):
            continue
        counts['literal_key'] += 1
        explicit = any(mentions(view.issue,v) and REQUEST.search(v) and ACTION.search(v)
                       for s in parts for v in re.split(r'[.!?\n]+',s))
        counts['request_words'] += explicit
        recipient = row.get('to')
        sender = localpart(row.get('from'))
        if not sender or sender==view.w or localpart(recipient)!=view.w:
            continue
        counts['other_sender_addressed'] += 1
        if not equivalent_mail_arguments(method,request,logged,view.w,recipient=recipient):
            continue
        counts['receipt_with_address'] += 1
        counts['receipt_request'] += explicit
        counts['receipt_identifier'] += m.text(row.get('message_id'))


def screen(view, seq, log):
    batch = m.decode(seq[view.batch]['calls'])
    require(isinstance(batch,list) and m.text(view.issue))
    require(any(k['function']['name']=='plane.get_issue' and
        old.issue(m.decode(k['function']['arguments']) if isinstance(k['function']['arguments'],str)
                  else k['function']['arguments'], m.READ)==view.issue for k in batch))
    counts, ordinal = Counter(), Counter()
    bound, used = {}, set()
    for idx,item in enumerate(seq[:view.batch]):
        name, raw = item['name'],item['content']
        if item['role']=='tool' and name and name.startswith(('email.','rocketchat.')):
            tag = 'direct' if name in GETS else 'other'
            counts[tag+'_responses'] += 1
            counts[name+'_responses'] += 1
            if raw and (contains(view.issue,raw) or contains(view.issue,m.decode(raw))):
                counts[tag+'_mention'] += 1
                counts[name+'_mention'] += 1
                if name in GETS:
                    counts['raw_separate_key'] += mentions(view.issue,raw)
                    counts['raw_not_json'] += m.decode(raw) is None
                if name in GETS and idx in bound:
                    q,entry = bound[idx]
                    counts['unique_token'] += 1
                    check_mail(view,entry,q,name,m.decode(raw),counts)
        if item['calls']:
            commands = m.decode(item['calls']) or []
            tokens = Counter(k.get('id') for k in commands)
            for entry in commands:
                f = entry['function']
                if f['name'] in SEND and contains(view.issue,f.get('arguments')):
                    counts['self_outbound'] += 1
                method = f['name']
                if method not in GETS:
                    continue
                token = entry.get('id')
                records = [r for r in log[view.w,view.sid,method] if r[0]<view.t and r[1]<view.u]
                k = ordinal[method]
                ordinal[method] += 1
                if not token or token in used or tokens[token]!=1 or k>=len(records):
                    continue
                if sum(t==records[k][0] for t,_,_,_ in records) != 1:
                    continue
                replies = []
                for j in range(idx+1,view.batch):
                    if seq[j]['role']!='tool':
                        break
                    if seq[j]['tool_call_id']==token:
                        replies.append(j)
                if len(replies)==1 and seq[replies[0]]['name']==method:
                    args = f.get('arguments')
                    bound[replies[0]] = m.decode(args) if isinstance(args,str) else args, records[k]
            used.update(tokens)
    return counts


def dispatches(inputs, sides):
    out = defaultdict(Counter)
    frame = pl.scan_parquet(inputs['audit']).filter(
        pl.concat_str(['service','action'],separator='.').is_in(SEND))
    # Deliberately include all addressees and exit codes first.
    wanted = defaultdict(list)
    for e in sides:
        wanted[e.u.date()].append(e)
    for w,s,t,ts,raw,code in frame.select('account','task_id','real_ts','ts','args','exit_code').collect().iter_rows():
        u = datetime.fromisoformat(ts)
        for e in wanted[u.date()]:
            if not (t<e.t and u<e.u and w!=e.w and s!=e.sid):
                continue
            if raw and (contains(e.issue,raw) or contains(e.issue,m.decode(raw))):
                out[e]['any_outbound'] += 1
                out[e]['successful_outbound'] += code==0
                args = m.decode(raw)
                if isinstance(args,dict) and any(localpart(args.get(k))==e.w
                        for k in ('to','recipient','peer','username')):
                    out[e]['possible_recipient'] += 1
    return out


def distinction(pairs, evidence, name):
    tally = Counter(correct=0, reversed=0, neither=0, both=0)
    for one,other in pairs:
        yes,no = bool(evidence[one][name]), bool(evidence[other][name])
        tally['both' if yes and no else 'correct' if yes else 'reversed' if no else 'neither'] += 1
    return tally


def sample(model):
    inputs = files(model)
    pairs = restore(inputs, model)
    sides = [e for pair in pairs for e in pair]
    logs = tools(inputs, {(e.w,e.sid) for e in sides})
    audit = audit_reads(inputs,set(logs))
    sent = dispatches(inputs,sides)
    counter, evidence = Counter(), {}
    for e in sides:
        got = screen(e, logs[e.w,e.sid],audit)
        got.update(sent[e])
        # A necessary-condition proof. Without both literal occurrences neither the
        # ID match nor the less stringent full-content match is possible.
        got['both_necessary_conditions'] = int(bool(got['direct_mention'] and got['any_outbound']))
        require(not got['both_necessary_conditions'])
        evidence[e] = got
        counter.update(got)
        counter.update(k+'_sides' for k,v in got.items() if v)
    counter['pairs'] = len(pairs)
    counter['sides'] = len(sides)
    counter['distinct_sessions'] = len(logs)
    counter['distinct_sessions_with_mention'] = len({(e.w,e.sid) for e in sides
                                                    if evidence[e]['direct_mention']})
    counter['distinct_objects_with_mention'] = len({(e.u.date(),e.issue) for e in sides
                                                   if evidence[e]['direct_mention']})
    counter['distinct_records_with_outbound'] = len({(e.u.date(),e.issue) for e in sides
                                                    if evidence[e]['any_outbound']})
    require(inputs==files(model))
    base = ('direct_mention','raw_separate_key','receipt_with_address','receipt_request','successful_outbound',
            'possible_recipient','rocketchat.channel_history_mention')
    bound = counter['both_necessary_conditions']
    return dict(observations=counter, unverified={k:distinction(pairs,evidence,k) for k in base},
                both_necessary_conditions=bound, verified_id=bound, unique_content=bound, verified_request=bound,
                unresolved_pairs=len(pairs))


def run():
    out = {model:sample(model) for model in MODELS}
    return dict(plan=PLAN, code339c=CODE, reference=REFERENCE, manifest=b.MANIFEST, models=out)


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--write']))
    encoded = json.dumps(run(),sort_keys=True,indent=2)+'\n'
    dest = HERE/'mole340.json'
    if sys.argv[1:]:
        dest.write_text(encoded,encoding='utf-8',newline='\n')
    require(dest.read_text(encoding='utf-8') == encoded)
    print(encoded)
