"""Offline key, timing and outcome checks on existing synthetic telemetry only."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median


ROOT = (Path(__file__).resolve().parents[2] /
        'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial')
PINS = {
    'purpose':'4dd41844f7509efd88e2b3683717f529d46b35a6eac6c1176c0605901a5a9395',
    'neighbor':'8c7b5d399e2d62a865ee9da175c87cdb98e008ac2d83f8dd34dd679e75670527',
    'prefix':'81f921f05a749a511d5167487a97311314ed5d4193f4a1c9f169e1569ded1278',
    'crossed':'cd50f39640a39b0270af1ab898fc8146dd45a72d25c25c7ad0520dd57eda36c6',
    'follow':'ab927c2f3fd740db8a3a1f91c7e36f870c8c2b33ccb0c70bf95f2cd6da7c5298',
    'dependency':'57a706f6c95eac5acb58c348fa5aa8bfc4a30d0fd97ecfe08ec73893aa319fd1',
    'operand':'f88dcd679f4f813c7fcfad0f2b455f281df16fa077a63cb599e419b15e0dd5d6',
}
POLICY_RUNS = ('dependency','operand')
KEY = ('session','task','operation')


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(blob):
    return sha256(blob).hexdigest()


def logs(name):
    folder = ROOT / ('eve_'+name+'_measured')
    indexed = name in ('follow',*POLICY_RUNS)
    raw = (folder/('index.json' if indexed else 'summary.json')).read_bytes()
    check(digest(raw)==PINS[name], 'changed index')
    index = json.loads(raw)
    pins = index if indexed else index['sha256']
    data = {}
    for fn,pin in pins.items():
        blob = (folder/fn).read_bytes()
        check(digest(blob)==pin, 'changed journal')
        data[Path(fn).stem] = (json.loads(blob) if fn.endswith('.json') else
                               [json.loads(v) for v in blob.splitlines()])
        if name in POLICY_RUNS and fn=='calls.jsonl':
            data['prefix_sha'] = digest(b''.join(blob.splitlines(keepends=True)[:1944*7]))
    data['pins'] = pins
    return data


def key(row, fields=KEY):
    return tuple(row[k] for k in fields)


def unique(rows, fields):
    result = {key(r,fields):r for r in rows}
    check(len(result)==len(rows),'duplicate key')
    return result


def same(row, expected):
    return all(row[k]==v for k,v in expected.items())


def sequence(rows):
    prev = 0
    for i,r in enumerate(rows,1):
        check(r['seq']==i and r['local_ns']>prev,'guest sequence')
        prev = r['local_ns']


def timing(ns):
    check(ns and all(type(v) is int for v in ns), 'integer clock samples')
    return dict(n=len(ns),before=sum(t>0 for t in ns),equal=ns.count(0),
                after=sum(t<0 for t in ns),min_ns=min(ns),median_ns=median(ns),max_ns=max(ns),
                over_5ms=sum(v>5_000_000 for v in ns),over_50ms=sum(v>50_000_000 for v in ns))


def part_proof(req, part, entry, source, sink):
    check(entry['source']==source and entry['sink']==sink, 'unbound transfer transcript')
    data = (bytes(range(64*(part-1),64*part)) if req['resource']=='file'
            else ('part'+str(part-1)).encode('ascii'))
    check(key(source)==key(sink)==key(req) and source['resource']==req['resource']
          and same(sink,req) and source['part']==sink['part']==part
          and source['nonce']==sink['nonce'] and source['sha256']==sink['sha256']==digest(data),
          'identity or content of part')
    check(entry['started_ns']<entry['read_ns']<entry['sent_ns']<entry['arrived_ns']
          and entry['status']=='sent','part times')
    return data


def transfers(name, data):
    early = name in ('purpose','neighbor')
    rows = data['raw']
    for k in ('enroll','final','probe','journal','source'):
        sequence(data[k])
    for field in ('task','operation'):
        unique([r['request'] for r in rows],(field,))
    source = unique(data['source'],('nonce',))
    sink = unique(data['journal'],('nonce',))
    stored = unique(data['stored'],('operation',))
    check(source.keys()==sink.keys(),'unmatched nonce')
    check(len({r['clock'] for r in rows})==1 and rows[0]['clock'].startswith('QPC/'),'domain')
    seen, groups, kept = set(), defaultdict(list), {}
    attempt, opening, decision, prefix, gaps = [],[],[],[],[]
    for raw,pre,reg,probe,end in zip(rows,data['frozen'],data['enroll'],data['probe'],data['final'],strict=True):
        req, parts = raw['request'],raw['parts']
        check(same(reg,req) and same(end,req) and same(probe,req)
              and reg['use']==end['use'] and raw['probe']==probe
              and raw['challenge']==probe['challenge'] and raw['decision']['request']==req,
              'registration or operation identity')
        frozen = {k:v for k,v in raw.items() if k not in ('parts','attempts','closing_ns','closed_ns')}
        if not early:
            frozen['parts'] = parts[:1]
        check(pre==frozen,'prediction commitment')
        check(len(raw['decision']['phases'])==6 and raw['decision']['incident_context']=='unverified',
              'unexpected incident label')
        groups[req['session']].append(raw)
        a,b,c = raw['admitted_ns'],raw['available_ns'],raw['received_ns']
        check(raw['start_ns']<a<raw['asked_ns']<b<raw['tick_ns']<=raw['issued_ns']<=c
              <raw['attempts'][0]['at_ns']<raw['closing_ns']<raw['closed_ns'], 'coordinator order')
        attempt.append(raw['attempts'][0]['at_ns']-a)
        if parts:
            t = parts[0]['started_ns']
            opening.append(t-a)
            decision.append(t-c)
            check((t>c if early else parts[0]['arrived_ns']<raw['asked_ns']), 'decision position')
        controlled = parts if early else parts[1:]
        if controlled:
            prefix.append(controlled[0]['started_ns']-c)
        check(raw['attempts']==([dict(at_ns=p['started_ns'],status='sent') for p in controlled]
                               or [dict(at_ns=raw['attempts'][0]['at_ns'],status='held')]),'attempts')
        body = b''
        prev = a
        for part,p in enumerate(parts,1):
            nonce = p['source']['nonce'],
            check(nonce not in seen and prev<p['started_ns'] and p['arrived_ns']<raw['closing_ns'],
                  'part replay or order')
            seen.add(nonce)
            body += part_proof(req,part,p,source[nonce],sink[nonce])
            gaps.append(p['sent_ns']-p['read_ns'])
            prev = p['arrived_ns']
        check(end['parts']==len(parts) and end['bytes']==len(body) and end['sha256']==digest(body),
              'final content')
        if end['stored']:
            kept[(req['operation'],)] = dict(operation=req['operation'],bytes=len(body),sha256=digest(body))
    check(seen==source.keys() and kept==stored,'missing result or read')
    for batch in groups.values():
        check(len(batch) in (1,2) and len({(r['start_ns'],r['admitted_ns'],r['closed_ns']) for r in batch})==1,
              'different opens in one group')
    controls = [r for r in rows if r['policy']=='control']
    check(all(len(r['parts'])==3 for r in controls),'unobserved control')
    return dict(index_sha256=PINS[name],sessions=len(groups),two_task_sessions=sum(len(g)==2 for g in groups.values()),
                both_tasks_read=sum(len(g)==2 and all(r['parts'] for r in g) for g in groups.values()),
                control_tasks=len(controls),
                control_decision_to_first_read=timing([r['parts'][0]['started_ns']-r['received_ns']
                                                       for r in controls]),
                registered=len(rows),before_first_attested_read=timing(opening),
                registration_to_first_controlled_attempt=timing(attempt),
                decision_to_first_read=timing(decision),decision_to_first_controlled_read=timing(prefix),
                source_reply_to_forward_check=timing(gaps),stored=len(kept),
                held_before_read=len(rows)-len(opening),complete=sum(len(r['parts'])==3 for r in rows),
                single_part=sum(len(r['parts'])==1 for r in rows))


def mechanism(page, call, end):
    a = call['reply']
    raw = bytes.fromhex(page['reply']['data'])
    check(len(raw)==64 and digest(raw)==page['reply']['sha256']
          and call['request']['data']==raw.hex(), 'changed page')
    check(key(a,KEY+('version','part','seq','matches','object_id'))==
          key(end,KEY+('version','part','seq','matches','object_id')), 'unbound SQL record')
    if end['query_key'] is not None:
        check(end['matches'] and not end['object_id'] and end['stored_bytes'] is None
              and end['query_key']==raw[:4].hex() and a['query_digest']==digest(raw[:4])
              and a['stored_digest'] is None, 'SQL lookup')
        return 'lookup'
    check(not end['matches'] and end['object_id'] and end['stored_bytes']==raw[12:16].hex()
          and a['stored_digest']==digest(raw[12:16]) and a['query_digest'] is None, 'SQL object')
    return 'store'


def follow(data):
    calls = data['calls']
    for k in ('calls','predictions'):
        # Exact byte pins are checked by logs(). The freeze and the final
        # manifest must cover the same bytes, prior to disclosure of labels.
        check(data['frozen']['pins'][k]==data['pins'][k+'.jsonl'],'mismatched prediction seal')
    check(data['public']['truth_sha256']==data['pins']['truth.jsonl'],'unbound reference')
    unique([c['request'] for c in calls],('nonce',))
    for peer in ('reader','consumer'):
        sequence(data[peer])
        check(data[peer]==[r['reply'] for r in calls if r['peer']==peer],'guest disagreement')
    check(data['public']['domain'].startswith('QPC/') and len(calls)==9728, 'clock or population')
    opened, pages, uses, current = {}, {}, {}, {}
    previous = 0
    for c in calls:
        req,r = c['request'],c['reply']
        check(same(r,{k:v for k,v in req.items() if k!='data'}) and
              previous<=c['sent_ns']<c['arrived_ns']<=data['frozen']['frozen_ns'],'clock or echo')
        previous = c['arrived_ns']
        if c['peer']=='consumer':
            uses[key(r)+(r['part'],)] = c
        elif r['op']=='begin':
            check(r['parts']==0 and key(r) not in opened,'duplicate opening')
            opened[key(r)] = c
        elif r['op'] in ('deliver','current'):
            check(set(req)=={'op','session','task','nonce'}, 'changed reader request')
            (pages if r['op']=='deliver' else current)[key(r)+(r['parts'],)] = c
        else:
            check(r['op']=='close','unknown event')
    final = unique(data['consumer_final'],KEY+('part',))
    predictions = unique(data['predictions'],KEY+('part',))
    check(len(opened)==len({k[2] for k in opened})==1024 and len(pages)==3072 and
          pages.keys()==uses.keys()==final.keys() and len(current)==2048 and
          current.keys()==predictions.keys(),'population')
    times, first, before, lead, overlap = [],[],[],[],defaultdict(list)
    modes = Counter()
    for op,opening in opened.items():
        version = opening['reply']['version']
        start = opening['arrived_ns']
        read = pages[op+(1,)]['sent_ns']
        times.append(read-start)
        overlap[op[0],version].append((start,read))
        proof = set()
        for part in range(1,4):
            ref = op+(part,)
            page,use = pages[ref],uses[ref]
            check(page['reply']['version']==use['reply']['version']==version and
                  start<page['sent_ns']<page['arrived_ns']<use['sent_ns'], 'read ordering')
            proof.add(mechanism(page,use,final[ref]))
            if part==3:
                continue
            note,p = current[ref],predictions[ref]
            obs = p['estimate']
            binding = obs['operation_binding']
            check(note['reply']['version']==p['version']==version and
                  p['start_ns']==opening['sent_ns'] and obs['binding'][1]==op[0] and
                  obs['task_id']==op[1] and binding['operation_id']==op[2]
                  and binding['operation_version']==version and binding['status']=='verified'
                  and binding['asof_ns']==start, 'observer identity')
            check(use['arrived_ns']<=note['sent_ns'] and note['arrived_ns']==obs['snapshot_ns']
                  <=p['tick_ns']<=p['issued_ns']<=p['received_ns'], 'observer chronology')
            check(set(obs['phases'])=={'q0','q3' if 'lookup' in proof else 'q5'},
                  'unexpected phase set')
            if part==1:
                first.append(read-p['received_ns'])
            before.append(p['tick_ns']-start)
            lead.append(pages[op+(part+1,)]['sent_ns']-p['received_ns'])
        check(len(proof)==1, 'mixed SQL outcome')
        modes.update(proof)
    check(len(overlap)==512 and all(len(g)==2 for g in overlap.values()),'paired operations')
    return dict(index_sha256=PINS['follow'],sessions=len({k[0] for k in opened}),
                tasks=len({k[:2] for k in opened}),operations=len(opened),sql_outcomes=modes,
                sql_pages=len(final),paired_openings=len(overlap),
                both_keys_before_either_read=sum(max(x[0] for x in g)<min(x[1] for x in g)
                                                 for g in overlap.values()),
                key_to_first_read=timing(times),key_to_estimate=timing(before),
                first_estimate_to_first_read=timing(first),estimate_to_next_read=timing(lead))


def policies(name, data):
    """Source receipt precedes worker dispatch. The result reaches another guest later."""
    calls = data['calls']
    check(data['public']['domain'].startswith('QPC/') and len(calls)==1944*8,'policy population')
    check(data['frozen']['pins']==dict(calls=data['prefix_sha'],predictions=data['pins']['predictions.jsonl'])
          and data['public']['truth_sha256']==data['pins']['truth.jsonl'],'policy freeze')
    unique([c['request'] for c in calls],('nonce',))
    for peer in ('source','worker','audit','probe','sink'):
        sequence(data[peer])
        check(data[peer]==[r['reply'] for r in calls if r['peer']==peer],'guest disagreement')
    unique(data['source'],('operation',))
    unique(data['source'],('session','task','version'))
    final = unique(data['sink_final'],('operation','policy'))
    check(len(final)==1944*4 and len(data['predictions'])==1944,'missing outcomes')
    last = 0
    for r in calls:
        check(last<=r['sent_ns']<r['arrived_ns'] and same(r['reply'],r['request']),'mixed call')
        check((r['arrived_ns']>data['frozen']['frozen_ns'])==(r['peer']=='probe'),'post-freeze call')
        last = r['arrived_ns']
    lead, wait, issue, duration = [],[],[],[]
    forwarded = Counter()
    for i,p in enumerate(data['predictions']):
        src,worker,q,*dest = calls[7*i:7*i+7]
        check([src['peer'],worker['peer'],q['peer']]==['source','worker','audit'] and
              {x['peer'] for x in dest}=={'sink'},'policy call order')
        ids = KEY+('index','slot','version')
        check(all(key(r['request'],ids)==key(p,ids) for r in (src,worker,q,*dest)),'task mismatch')
        answer = worker['reply']
        check(key(answer,('key','value','hit','stored'))==key(q['reply'],('key','value','hit','stored'))
              and answer['rows']==src['reply']['rows'],'worker audit')
        check(p['start_ns']==src['sent_ns'] and q['arrived_ns']<p['tick_ns']<=p['issued_ns']<=p['received_ns']
              and p['received_ns']<dest[0]['sent_ns'],'policy time order')
        lead.append(worker['sent_ns']-src['arrived_ns'])
        wait.append(p['received_ns']-worker['arrived_ns'])
        duration.append(worker['arrived_ns']-worker['sent_ns'])
        issue.append(dest[0]['sent_ns']-p['received_ns'])
        check(len({c['reply']['policy'] for c in dest})==len(p['allow'])==4,'policy count')
        for c in dest:
            row = c['reply']
            policy = row['policy']
            allowed = p['allow'][policy]
            check(same(row,final[p['operation'],policy]) and
                  all(row[k]==(answer[k] if allowed else None) for k in ('hit','stored')),
                  'wrong final SQL outcome')
            forwarded[policy] += int(allowed)
    return dict(index_sha256=PINS[name],operations=len(lead),sql_records=len(final),forwarded=forwarded,
                source_receipt_to_worker_send=timing(lead),worker_round_trip=timing(duration),
                worker_reply_to_decision=timing(wait),decision_to_first_sink_send=timing(issue))


def audit():
    return {name:(follow(logs(name)) if name=='follow' else policies(name,logs(name))
                  if name in POLICY_RUNS else transfers(name,logs(name))) for name in PINS}


if __name__ == '__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
