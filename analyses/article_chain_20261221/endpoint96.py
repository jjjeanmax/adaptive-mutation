"""Passive two-archive audit. No scenario, role, clock or ID in the action signature."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial')
PINS = {
    'service': 'c465e28e0fbb7fbf270ba34a591826e23145765b823809cbfb0300ce18126e06',
    'follow': 'ab927c2f3fd740db8a3a1f91c7e36f870c8c2b33ccb0c70bf95f2cd6da7c5298',
}
KEY = ('session','task','operation','version')
DUE = 250_000_000


def check(ok, note):
    if not ok:
        raise ValueError(note)


def strict(pairs):
    out = dict(pairs)
    check(len(out)==len(pairs), 'duplicate JSON field')
    return out


def ns(n):
    check(type(n) is int and n>0, 'clock')
    return n


def key(r):
    s,t,o,v = (r[name] for name in KEY)
    check(all(type(x) is str and x for x in (s,t,o)) and type(v) is int and v in (1,2), 'key')
    return s,t,o,v


def insert(table, k, row):
    check(k not in table, 'duplicate key')
    table[k] = row


def pinned(name):
    folder = BASE/('eve_'+name+'_measured')
    raw = (folder/'index.json').read_bytes()
    check(sha256(raw).hexdigest()==PINS[name], 'unrecognized index')
    index = json.loads(raw,object_pairs_hook=strict)

    def read(file):
        data = (folder/file).read_bytes()
        check(sha256(data).hexdigest()==index[file], 'archive member')
        return data

    frozen = json.loads(read('frozen.json'),object_pairs_hook=strict)
    public = json.loads(read('public.json'),object_pairs_hook=strict)
    check(public['truth_sha256']==index['truth.jsonl'] and
          all(index[k+'.jsonl']==v for k,v in frozen['pins'].items()), 'seal')

    def rows(log):
        for line in read(log+'.jsonl').splitlines():
            yield json.loads(line,object_pairs_hook=strict)

    return rows, public['jobs'], ns(frozen['frozen_ns'])


def joined(call, reply):
    """Use only the coordinator clock to bound availability."""
    check(call['reply']==reply, 'executor and receipt disagree')
    for k,v in call['request'].items():
        if k!='data':
            check(k in reply and reply[k]==v, 'different task, nonce or payload')
    start, arrival = ns(call['sent_ns']), ns(call['arrived_ns'])
    check(start<=arrival, 'negative duration')
    return start, arrival


def facts(rows, peers):
    logs = {p:iter(rows(p)) for p in peers}
    previous, seen = 0, set()
    seq, guest_clock = Counter(), Counter()
    for c in rows('calls'):
        p = c['peer']
        check(p in logs, 'unexpected peer')
        r = next(logs[p],None)
        check(r is not None, 'missing local reply')
        sent, arrival = joined(c,r)
        seq[p] += 1
        check(r['seq']==seq[p] and ns(r['local_ns'])>=guest_clock[p], 'bad local chronology')
        guest_clock[p] = r['local_ns']
        check(previous<=sent and r['nonce'] not in seen, 'reordered or repeated call')
        previous = arrival
        seen.add(r['nonce'])
        # The origin peer also records an assigned incident flag. Its receipt
        # contributes no input and can never be selected as action evidence.
        if p!='origin':
            yield p,r,sent,arrival,c['request']
    check(all(next(gen,None) is None for gen in logs.values()), 'unused reply')


def timing(pred,arrival,cut,close,frozen):
    tick,issued,received = (ns(pred[x+'_ns']) for x in ('tick','issued','received'))
    start = ns(pred['start_ns'])
    check(start<=ns(arrival)<ns(cut)<=tick<=issued<=received<=frozen, 'not available before cut')
    return dict(lead_ns=cut-arrival, latency_ns=received-start,
                timely=received-start<=DUE and received<ns(close))


def service_record(target, zones):
    check(key(target)==key(zones),'zone binding')
    req, result = target['request'],target['result']
    check(all(req[k]==result[k] for k in ('id','src','dst','channel')), 'different service response')
    z = {row['endpoint']:row['zone'] for row in zones['entries']}
    check(len(z)==len(zones['entries']), 'ambiguous zone')
    if result['channel'] is None:
        return None
    check(bool(result['channel']) and result['access'] is result['items'] is None, 'mixed action')
    src,dst = z[result['src']],z[result['dst']]
    check(src!=dst and not any(row['external'] for row in zones['entries']
                              if row['endpoint'] in (result['src'],result['dst'])), 'not cross-zone')
    return ('logical_channel',src,dst)


def service(rows,frozen):
    target,zones,close,obs = {},{},{},{}
    for peer,row,sent,arrival,_ in facts(rows, ('origin','target','zones')):
        insert(target if peer=='target' else zones,key(row),(row,arrival))
    for row in rows('close'):
        for op in row['operations']:
            insert(close,op,row['closed_ns'])
    check(target.keys()==zones.keys() and set(close)=={k[2] for k in target}, 'missing endpoint')
    for pred in rows('predictions'):
        if pred['arm']!='unattributed':
            continue
        k = key(pred)
        check(k in target, 'foreign prediction')
        a,t = target[k]
        b,u = zones[k]
        signature = service_record(a,b)
        timing_data = timing(pred,max(t,u),pred['cut_ns'],close[k[2]],frozen)
        insert(obs,k+(0,), (signature,timing_data,pred['prediction']['phases']))
    check(len(obs)==len(target), 'missing operation decision')
    return obs


def consumed(read, request, consumer):
    check(key(read)==key(consumer) and read['parts']==consumer['part'], 'delivery binding')
    body = bytes.fromhex(read['data'])
    check(read['data']==request['data'] and len(body)==64 and
          read['sha256']==sha256(body).hexdigest(),'different page')
    if consumer['stored_digest'] is None:
        check(consumer['query_digest']==sha256(body[:4]).hexdigest() and consumer['matches'],
              'unconfirmed lookup')
        return None
    check(consumer['stored_digest']==sha256(body[12:16]).hexdigest() and consumer['object_id']
          and consumer['matches'] is consumer['query_digest'] is None,'unconfirmed object')
    # The digest is anonymous content equality, object ID only a binding check.
    return ('stored_object',len(body),consumer['stored_digest'])


def follow(rows,frozen):
    deliveries,outputs,snapshots,obs = {},{},{},{}
    for peer,row,sent,arrival,request in facts(rows, ('reader','consumer')):
        if peer=='consumer':
            k = key(row)+(row['part'],)
            check(k in deliveries, 'unknown delivery')
            page,_,at = deliveries[k]
            check(at<=sent, 'receipt before delivery')
            insert(outputs,k,(consumed(page,request,row),arrival))
        elif row['op']=='deliver':
            insert(deliveries,key(row)+(row['parts'],),(row,sent,arrival))
        elif row['op']=='current':
            insert(snapshots,key(row)+(row['parts'],),arrival)
    check(deliveries.keys()==outputs.keys(), 'missing result')
    for pred in rows('predictions'):
        part = pred['part']
        check(type(part) is int and part in (1,2), 'part')
        k = key(pred)+(part,)
        signature,arrival = outputs[k]
        # Check receipt before the snapshot. Next part only bounds the
        # actionability of the answer and is never part of the signature.
        cut = snapshots[k]
        check(cut==pred['estimate']['service_cut_ns'],'different cut')
        close = deliveries[key(pred)+(part+1,)][1]
        timing_data = timing(pred,arrival,cut,close,frozen)
        insert(obs,k,(signature,timing_data,pred['estimate']['phases']))
    check(obs.keys()==snapshots.keys()=={k for k in deliveries if k[-1] in (1,2)},'coverage')
    return obs

def roster(obs):
    """One exact operation per version. Never conflate a session with a task."""
    bindings, operations = {}, set()
    for s,t,op,v,part in obs:
        check(type(v) is int and v in (1,2), 'invalid version')
        check(bindings.setdefault((s,t,v),op)==op, 'multiple operations for one task version')
        operations.add(op)
    check(len(operations)==len(bindings), 'operation reused across task versions')
    tasks = {(s,t) for s,t,v in bindings}
    check(len(bindings)==2*len(tasks), 'missing task version')
    check(set(Counter(s for s,t in tasks).values())=={2}, 'unpaired tasks')
    return bindings


def labels(rows,jobs,name):
    out = {}
    phases = ('q0','q0','q0','q1','q2','q4') if name=='service' else ('q0',None,None,'q3',None,'q5')
    for job,gold in zip(jobs,rows('truth'),strict=True):
        check(all(job[k]==gold[k] for k in ('session','tasks')) and
              len(gold['tasks'])==2 and len(gold['bits'])==4,'incorrect role roster')
        for i,b in enumerate(gold['bits']):
            check(type(b) is int and b in range(6) and phases[b] is not None, 'invalid role')
            insert(out,(gold['session'],gold['tasks'][i%2],1+i//2),phases[b])
    return out


def describe(obs,roles,other):
    bindings = roster(obs)
    check(bindings.keys()==roles.keys(),'missing role or task')
    slots, stats, signatures = set(), defaultdict(Counter), defaultdict(Counter)
    role_free_actions = {}
    examples = Counter()
    for (s,t,op,v,part),(signature,clock,phases) in obs.items():
        check(role_free_actions.setdefault((s,t,v),signature is not None)==(signature is not None),
              'action changed within operation')
        if signature is None:
            continue
        label = roles[s,t,v]
        check(label in ('q0',other), 'incompatible truth')
        slots.add((s,t,v))
        examples[label] += 1
        signatures[(v,part,signature)][label] += 1
        c = stats[label]
        c['observations'] += 1
        c['timely'] += int(clock['timely'])
        c['ambiguous_pair'] += int(phases==['q0',other])
        c['min_lead_ns'] = min(c.get('min_lead_ns',clock['lead_ns']),clock['lead_ns'])
        c['max_latency_ns'] = max(c['max_latency_ns'],clock['latency_ns'])
    for k in slots:
        stats[roles[k]]['operations'] += 1
    upper = sum(max(y.values()) for y in signatures.values())
    pairs = sum(min(y['q0'],y[other]) for y in signatures.values())
    return dict(sessions=len(bindings)//4,tasks=len(bindings)//2,operations=len(bindings),
                observations=len(obs),selected_operations=len(slots),selected_observations=sum(examples.values()),
                classes=dict(stats),signature_groups=len(signatures),
                mixed_groups=sum(len(y)==2 for y in signatures.values()),
                paired_equal_signatures=pairs,forced_max_correct=upper,
                counts_by_signature=sorted([y['q0'],y[other]] for y in signatures.values()))


def overlap(a,b):
    left,right = roster(a),roster(b)
    return dict(session=len({s for s,t,v in left}&{s for s,t,v in right}),
                session_task=len({(s,t) for s,t,v in left}&{(s,t) for s,t,v in right}),
                session_task_version=len(left.keys()&right.keys()),
                session_task_version_operation=len(left.items()&right.items()))


def report():
    service_rows,sa,sf = pinned('service')
    follow_rows,fa,ff = pinned('follow')
    a = service(service_rows,sf)
    b = follow(follow_rows,ff)
    # Signatures, time checks and joins are completed before either role table is parsed.
    common = overlap(a,b)
    sa_roles = labels(service_rows,sa,'service')
    fa_roles = labels(follow_rows,fa,'follow')
    return dict(index_sha256=PINS,
                scope='Teaching roles in separate archives. No linked q4 to q5 transition or corporate truth.',
                features='Action, logical zone pair or content equality, task version and part. No role, IDs, order or timing.',
                group_order=['routine','exercise'],overlap=common,
                channel=describe(a,sa_roles,'q4'),storage=describe(b,fa_roles,'q5'))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']), 'arguments')
    d = report()
    path = HERE/'endpoint96.json'
    if sys.argv[1:]:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(d,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(d==json.loads(path.read_bytes()),'changed results')
    print(d['overlap'],d['channel'],d['storage'])
