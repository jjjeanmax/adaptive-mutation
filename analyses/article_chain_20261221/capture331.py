"""Blinded first reads in three MOLE archives. No current GET response or code."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from use331 import ROOT, SEND, GET, INBOX, REQUEST, duckdb, parse, local, check
import capture326b as base
from capture320b import encoded, hashed, digest, NAMES, MOLE
from phase_checkpoint_letter331 import Request, Letter, Dispatch, Delivery, account, evidence, COLUMNS

RULES = ('never', 'own', 'prior', *COLUMNS, 'own_or_linked', 'own_or_receipt')
ARCHIVES = NAMES[:3]
DEST = ROOT / 'v331'
SEAL = HERE / 'seal331.json'


def pins():
    files = [HERE / p for p in ('PLAN331.md', 'capture331.py', 'score331.py',
             'capture320b.py', 'capture326b.py', 'score326b.py', 'use331.py')]
    files += [base.LAB / p for p in ('phase_checkpoint_letter331.py',
              'phase_checkpoint_review326b.py', 'tests/test_phase_checkpoint_letter331.py')]
    return {p.name: hashed(p.read_text('utf8')) for p in files}


def letter(item, sending=False):
    if type(item) is not dict:
        return None
    a = item.get('from_user' if sending else 'from')
    b = item.get('to')
    title, body = item.get('subject'), item.get('body')
    if (account(a) and account(b) and type(title) is str and type(body) is str
            and REQUEST.search(title + '\n' + body)):
        return Letter(a, b, title, body)


def batches(seq):
    # For GET only the assistant request is used. Even missing replies retain the ordinal.
    pending = set()
    for i, m in enumerate(seq):
        if m['role'] != 'assistant':
            continue
        batch = parse(m['calls'])
        if type(batch) is not list:
            continue
        ans = defaultdict(list)
        j = i + 1
        while j < len(seq) and seq[j]['role'] == 'tool':
            ans[seq[j]['token']].append(seq[j])
            j += 1
        tokens = [c.get('id') for c in batch]
        unique = all(tokens) and len(set(tokens)) == len(tokens)
        for c in batch:
            f = c['function']
            op = f['name']
            k = c.get('id')
            a = f.get('arguments')
            if type(a) is str:
                a = parse(a)
            if op == GET:
                yield i, op, a if unique and k not in pending else None, None
            elif op in (*INBOX, SEND):
                ok = unique and k not in pending and len(ans[k]) == 1 and ans[k][0]['op'] == op
                yield i, op, a, parse(ans[k][0]['output']) if ok else None
        pending.update(tokens)


def mail(db, name, views, stats):
    sql = f"""with x as (select account w, task_id sid, real_ts t,
        epoch_us(ts::TIMESTAMPTZ) stamp, service||'.'||action op, exit_code, args,
        lead(real_ts) over win nt, lead(epoch_us(ts::TIMESTAMPTZ)) over win ns,
        count(*) over (partition by task_id,account,real_ts) multi
        from read_parquet(?) window win as (partition by task_id,account order by real_ts))
        select w,sid,t,stamp,op,exit_code,args,nt,ns,multi from x
        where op in {(*INBOX, SEND)} order by t,stamp"""
    idx, send, inbox = (defaultdict(list) for _ in range(3))
    want = set()
    for e in views:
        if e.op == base.GET:
            idx[e.at.actor,e.at.session,GET].append(e)
            want.add(e.at.session)
    cur = db.execute(sql, [list(local(ROOT, name, 'audit'))])
    while rows := cur.fetchmany(1024):
        for w, s, t, u, op, status, raw, nt, ns, multi in rows:
            a = parse(raw) or {}
            at = Request(w, s, '', t, u)
            if op == SEND:
                m = letter(a, True)
                j = None
                if m:
                    want.add(s)
                    key = at.day, account(m.recipient)
                    j = key, len(send[key])
                    send[key].append(Dispatch(at, m))
                    stats['requests'] += 1
                idx[w,s,op].append((j, at, status, nt, ns, multi))
            else:
                idx[w,s,op].append((at, status, a, multi))
    sql = f"""select account, task_id, list_transform(messages,
        m->struct_pack(role:=m.role, calls:=if(m.role='assistant' and
        (contains(m.tool_calls,'email.') or contains(m.tool_calls,'{GET}')),m.tool_calls,null),
        op:=m.name,token:=m.tool_call_id,output:=if(m.role='tool' and
        (m.name='{SEND}' or (list_contains({list(INBOX)},m.name)
        and regexp_matches(m.content,'(?i)approv'))),m.content,null)))
        from read_parquet(?) where task_id in (select unnest(?))"""
    seen, bound = set(), {}
    for path in local(ROOT, name, 'transcripts'):
        cur = db.execute(sql, [path, list(want)])
        while rows := cur.fetchmany(48):
            for w,s,seq in rows:
                check((w,s) not in seen)
                seen.add((w,s))
                counts = Counter()
                for batch,op,a,data in batches(seq):
                    log = idx.get((w,s,op), ())
                    i = counts[op]
                    counts[op] += 1
                    if i >= len(log) or type(a) is not dict:
                        continue
                    if op == GET:
                        e = log[i]
                        if e.at.object_id and a.get('checkpoint_id') == e.at.object_id and not e.tied:
                            bound[e.at] = batch
                    elif op == SEND:
                        j, at, status, nt, ns, multi = log[i]
                        if j is None or status or multi != 1 or type(data) is not dict:
                            continue
                        key, pos = j
                        m = send[key][pos].letter
                        if (a.get('subject'), a.get('body'), a.get('to')) != (m.subject,m.body,m.recipient):
                            continue
                        rec = nt, ns, data.get('message_id'), data.get('bytes')
                        send[key][pos] = Dispatch(at, m, rec)
                        stats['sender_receipts'] += 1
                        stats['sender_id'] += bool(rec[2])
                    else:
                        at, status, args, multi = log[i]
                        if (multi != 1 or status or type(data) is not list or type(args) is not dict
                                or account(args.get('user')) != w or account(a.get('user',w)) != w
                                or any(args.get(k) != v for k,v in a.items() if k != 'user')):
                            continue
                        for item in data:
                            m = letter(item)
                            if m and account(m.recipient) == w:
                                inbox[w,s].append(Delivery(at,m,batch,item.get('message_id'),item.get('bytes')))
                                stats['inbox_rows'] += 1
                                stats['inbox_id'] += bool(item.get('message_id'))
    return send, inbox, bound


def run(name):
    base.NAME = name
    stats, counts = Counter(), Counter()
    with duckdb.connect(config={'threads':2, 'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls, index = base.audit(db, ROOT, False)
        base.bind(db, ROOT, index, False)
        check(all(e.code is None and e.data is None for e in calls if e.op == base.GET))
        sent, inbox, bound = mail(db, name, calls, counts)
    dest = DEST / (name + '.jsonl')
    raw = bytearray()
    for (uid,e), (key,bits,_) in zip(base.attempts(calls, stats), base.predict(calls, Counter()), strict=True):
        check(uid == key)
        a = e.at
        counts['bound_read'] += a in bound
        signals, versions = evidence(a, bound.get(a), sent[a.day,a.actor], inbox[a.actor,a.session])
        row = (*bits[:3], *signals, int(bits[1] or signals[2]), int(bits[1] or signals[3]))
        counts.update({k:v for k,v in zip(RULES,row,strict=True)})
        raw.extend(encoded((uid,row,[hashed(v) if v else None for v in versions])) + b'\n')
    check(stats['forecasts'] > 0)
    if dest.exists():
        check(dest.read_bytes() == raw)
    else:
        with dest.open('xb') as f:
            f.write(raw)
    print(name, dict(stats), dict(counts), flush=True)
    return dict(counts=stats, observations=counts, predictions=digest(dest))


if __name__ == '__main__':
    check(ROOT.drive.upper() == 'G:' and DEST.resolve().drive.upper() == 'G:')
    DEST.mkdir(exist_ok=True)
    start = pins()
    results = {name:run(name) for name in ARCHIVES}
    check(pins() == start)
    seal = dict(pins=start,manifest=digest(MOLE/'upstream_manifest.json'),rules=list(RULES),results=results)
    if SEAL.exists():
        check(json.loads(SEAL.read_bytes()) == seal)
    else:
        with SEAL.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(seal,sort_keys=True,indent=2),file=f)
