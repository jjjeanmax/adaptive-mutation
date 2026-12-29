"""Read-only post-hoc check of type mismatches in audit331. Aggregates only."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture331 as c
from phase_checkpoint_letter331 import Request, Delivery, Dispatch, account, before, mentions, evidence
from phase_mail_arguments import equivalent_mail_arguments
from score326b import classify


def scan(db, name, calls):
    recipients, records, sends = (defaultdict(list) for _ in range(3))
    keys, bound, candidates, counts = set(), {}, defaultdict(list), Counter()
    for e in calls:
        if e.op == c.base.GET:
            records[e.at.actor, e.at.session, c.GET].append(e)
    for uid, e in c.base.attempts(calls, Counter()):
        recipients[e.at.actor, e.at.session].append((uid, e.at))
        keys.add(e.at.session)
    sql = f"""with src as (select account w, task_id sid, service||'.'||action op,
        real_ts t, epoch_us(ts::TIMESTAMPTZ) stamp, args, exit_code,
        count(*) over (partition by account,task_id,real_ts) multi from read_parquet(?))
        select * from src where op='{c.SEND}' or
        (op in {c.INBOX} and sid in (select unnest(?))) order by t,stamp"""
    cur = db.execute(sql, [list(c.local(c.ROOT, name, 'audit')), list(keys)])
    while rows := cur.fetchmany(2048):
        for w, s, op, t, u, raw, code, multi in rows:
            a = c.parse(raw) or {}
            at = Request(w, s, '', t, u)
            if op == c.SEND:
                m = c.letter(a, True)
                if m:
                    sends[at.day, account(m.recipient)].append((Dispatch(at, m), code, multi))
            else:
                records[w, s, op].append((at, a, code, multi))
    sql = f"""select account,task_id,list_transform(messages,
        m->struct_pack(role:=m.role,calls:=if(m.role='assistant' and
        (contains(m.tool_calls,'email.') or contains(m.tool_calls,'{c.GET}')),m.tool_calls,null),
        op:=m.name,token:=m.tool_call_id,output:=if(m.role='tool' and list_contains({list(c.INBOX)},m.name)
        and regexp_matches(m.content,'(?i)approv'),m.content,null)))
        from read_parquet(?) where task_id in (select unnest(?))"""
    seen = set()
    for path in c.local(c.ROOT, name, 'transcripts'):
        cur = db.execute(sql, [path, list(keys)])
        while rows := cur.fetchmany(48):
            for w, s, seq in rows:
                c.check((w, s) not in seen)
                seen.add((w, s))
                index = Counter()
                for batch, op, a, data in c.batches(seq):
                    log = records.get((w, s, op), ())
                    k = index[op]
                    index[op] += 1
                    if k >= len(log) or type(a) is not dict:
                        continue
                    if op == c.GET:
                        e = log[k]
                        if e.at.object_id and a.get('checkpoint_id') == e.at.object_id and not e.tied:
                            bound[e.at] = batch
                        continue
                    if op not in c.INBOX or type(data) is not list:
                        continue
                    t, args, code, multi = log[k]
                    for item in data:
                        m = c.letter(item)
                        if not m or account(m.recipient) != w:
                            continue
                        for uid, at in recipients[w, s]:
                            if not before(t, at) or not mentions(m, at.object_id):
                                continue
                            counts[op] += 1
                            counts['appearances'] += 1
                            counts['exact_raw'] += all(args.get(j) == v for j,v in a.items() if j != 'user')
                            counts['canonical_decimal'] += (type(args.get('max_count')) is int and
                                                            a.get('max_count') == str(args['max_count']))
                            counts['default_inbox'] += args.get('folder') == 'INBOX'
                            counts['nonempty_message_id'] += bool(item.get('message_id'))
                            counts['qualified_user'] += args.get('user') != w
                            counts['qualified_' + op] += args.get('user') != w
                            counts['qualified_matches_recipient'] += (args.get('user') != w and
                                                                     args.get('user') == m.recipient)
                            ok = code == 0 and multi == 1 and equivalent_mail_arguments(
                                op, a, args, w, recipient=m.recipient)
                            counts['canonical_all_fields'] += ok
                            d = Delivery(t, m, batch, item.get('message_id'), item.get('bytes'))
                            candidates[uid].append((at, d, ok))
    old = json.loads((c.HERE/'audit331.json').read_bytes())[name]
    c.check(len(candidates) == old['first_reads'] and counts['appearances'] == old['appearances']
            and counts['exact_raw'] == old['args_bound'])
    stages = {}
    for uid, rows in candidates.items():
        a = rows[0][0]
        outbox = sends[a.day, a.actor]
        prior = [x for x, _, _ in outbox]
        deliveries = [d for _, d, ok in rows if ok]
        raw, _ = evidence(a, bound.get(a), prior, [d for _,d,_ in rows])
        bits, versions = evidence(a, bound.get(a), prior, deliveries)
        ok_sends = [x for x, code, multi in outbox if not code and multi == 1]
        ok_bits, _ = evidence(a, bound.get(a), ok_sends, deliveries)
        stages[uid] = dict(candidates=1, order_only=raw[1], same_letter_ignoring_args=raw[2],
                           sent=bits[0], received=bits[1], linked=bits[2],
                           success_link=int(bits[2] and ok_bits[2]),
                           linked_version_specified=int(bool(versions[2])))
    return counts, stages


def check_archive(name):
    c.base.NAME = name
    with c.duckdb.connect(config={'threads':2, 'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls, index = c.base.audit(db, c.ROOT, True)
        counts, stages = scan(db, name, calls)
        print(name, dict(counts), dict(sum((Counter(v) for v in stages.values()),Counter())),flush=True)
        c.base.bind(db, c.ROOT, index, True)
    log = defaultdict(list)
    for e in calls:
        log[e.at.day, e.at.object_id].append(e)
    stats = defaultdict(Counter)
    for uid, e in c.base.attempts(calls, Counter()):
        if uid not in stages:
            continue
        outcome = classify(e, log[e.at.day, e.at.object_id])
        for stage, member in stages.pop(uid).items():
            stats[stage]['total'] += member
            if member:
                stats[stage][str(outcome)] += 1
    c.check(not stages)
    print(name, json.dumps(stats, sort_keys=True), flush=True)


if __name__ == '__main__':
    seal = json.loads(c.SEAL.read_bytes())
    c.check(c.pins() == seal['pins'] and c.digest(c.MOLE/'upstream_manifest.json') == seal['manifest'])
    for archive in c.ARCHIVES[1:]:
        check_archive(archive)
