"""Passive R08B audit. No files written. Output is aggregate only.

python -I -B slack344.py
"""
from collections import Counter, defaultdict
from functools import reduce
from hashlib import sha256
import json
from operator import or_
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import conflict342 as g
import r08_342 as r
from score294 import metadata

OPS = g.p.OPS
GET = "GDCRX"


def sealed(path, pin, zipped=False):
    b = path.read_bytes()
    r.check(sha256(b).hexdigest() == pin)
    return json.loads(zlib.decompress(b) if zipped else b)


def guesses(table, history):
    """All eight next actions from the same closed prefix; no next event."""
    out = {}
    for key, op in enumerate(OPS):
        ans = table.get(key, 63)
        for i, t in enumerate(history):
            key |= t << (4 + 5*i)
            if key not in table:
                break
            ans = table[key]
        out[op] = ans
    return out


def route(e):
    n = r.cap.p.handler(e['method'], e['path'])
    return {1:'G' if e['path']=='/' else 'D', 2:'C', 3:'O',
            4:'H' if e['path']=='/handoff' else 'J', 5:'R', 6:'X'}[n]


def stream(rec, table):
    """Reconstruct lanes by actual bindings, without actor or client log."""
    active, issued, seen, failed, auth = {}, set(), set(), set(), {}
    past, vector, prior = {}, {}, {}
    first = guesses(table, [1])
    all_unknown = dict.fromkeys(OPS, 63)
    stopped = False
    rows = []
    for e in rec['events']:
        tok = e['request_id']
        if e['source'] == 'auth':
            r.check(tok not in auth)
            auth[tok] = e
        if not r.cap.p.direct(e):
            continue
        key = e['server_session_before_id']
        if key not in active and (len(past)>=2 or failed):
            stopped = True
        if key not in active and len(past) < 2 and not failed:
            r.check(key not in seen and key not in issued)
            lane = len(past) + 1
            active[key], past[lane], vector[lane] = lane, [1], first
        lane = active.get(key, 0)
        if stopped or lane in failed:
            lane = 0
        op = route(e)
        step = vector.get(lane, all_unknown)
        use = 'first' if key in issued and key not in seen else 'later' if key in issued else 'other'
        before = prior.get(lane)
        rows.append((lane, before, use, op, step))
        # The current outcome is available only for subsequent calls.
        seen.add(key)
        if op == 'O':
            grant = auth.pop(tok, None)
            if grant is None:
                r.check(lane != 0)
                failed.add(lane)
                continue
            nxt = grant['server_session_after_id']
            success = grant['success']
            r.check(grant['target_scope_id'] == e['target']
                    and grant['server_session_before_id'] == key
                    and grant['session_binding_status']=='actual_server_request_session'
                    and (nxt != key) == success)
            if success:
                r.check(nxt not in seen and nxt not in issued and nxt not in active)
                issued.add(nxt)
                if lane:
                    active[nxt] = active.pop(key)
        else:
            success = e['status']==200
        if lane:
            prior[lane] = len(rows)-1
            past[lane] = [2 + 2 * OPS.index(op) + success] + past[lane][:31]
            vector[lane] = guesses(table, past[lane])
    return rows


def audit():
    slug = json.loads((HERE/'r08_342.json').read_bytes())['sha256']
    packed = sealed(r.RAW, slug, True)
    r.check(packed['pins'] == r.pins())
    old = sealed(HERE/'forecasts326c.json',
                 json.loads((HERE/'scores326c.json').read_bytes())['forecasts'])
    bare = sealed(r.PRIOR, json.loads((HERE/'seal335.json').read_bytes())['forecasts'])
    frozen = sealed(g.DEST, json.loads((HERE/'seal342g.json').read_bytes())['sha256'], True)
    r.check(frozen['pins']==g.pins() and g.ARMS[1]=='any')
    table = g.train()[1].table
    records = list(r.cap.a.ARCH.m.source(r.ROOT))
    snapshots = [stream(rec,table) for rec in records]
    out = defaultdict(Counter)
    ranges = defaultdict(list)
    for i, (rec, rows, (refs, edges, _, vw)) in enumerate(zip(
            records, snapshots, metadata(r.ROOT), strict=True)):
        base = r.cap.unpack(old['records'][f'{i}/clean'])
        older = {k:r.cap.unpack(v) for k,v in bare['r08b'][str(i)].items()}
        pool = bytes.fromhex(packed['records'][i])
        masks = bytes.fromhex(frozen['r08'][i][1])
        r.check(len(rows)==len(refs)==len(base)//5 and len(masks)==len(pool)==8*len(refs))
        events = [e for e in rec['events'] if r.cap.p.direct(e)]
        clients = {e['actual_response_binding']['request_id']:e for e in rec['clients']}
        auth = {e['request_id']:e for e in rec['events'] if e['source']=='auth'}
        rot = {e['request_id']:e for e in rec['public_session_rotations']}
        focus = {j for q,x,y,_ in edges if q==3 for j in (x,y)}
        previous = {}
        for j,(row,e,ref) in enumerate(zip(rows,events,refs,strict=True)):
            lane,k,use,op,step = row
            state = vw['ordered'][j]
            q = 1<<state
            t = e['received_s']
            c = clients[e['request_id']]
            registered,strict,_,_,bound,tie,block,_ = masks[8*j:8*j+8]
            r.check(lane==bound and step[op]==registered and c['time_s']>=t
                    and 0 < e['latency_ms'] <= c['latency_ms'])
            if op=='C':
                for v in ('ordered','primary'):
                    out['catalog/'+v+'/'+use][vw[v][j]]+=1
            whole = reduce(or_, step.values())
            get = reduce(or_,(step[s] for s in GET))
            if j in focus:
                ranges['six/http_us'].append(e['latency_ms']*1000)
                ranges['six/client_ms'].append(c['latency_ms'])
                r.check(op=='C' and q in (1,8) and vw['primary'][j]==state
                        and e['method']=='GET' and e['received_s']==c['time_s'])
                out['before_type_bits/q'+str(state)][whole.bit_count()] += 1
                out['get_only_bits/q'+str(state)][get.bit_count()] += 1
            for name in ['all'] + (['full'] if i in r.cap.FULL else []) + (['six'] if j in focus else []):
                out[name].update(n=1, assigned=int(bool(lane)), linked=int(k is not None),
                   exact=int(registered==q), positive=int(ref[0]<ref[1]), blocked=block,
                   invariant=int(whole.bit_count()==1), invariant_right=int(whole==q),
                   get=int(e['method']=='GET'),
                   get_invariant=int(e['method']=='GET' and get.bit_count()==1),
                   get_invariant_right=int(e['method']=='GET' and get==q))
            prev = previous.get(ref[2])
            previous[ref[2]] = j
            r.check(not lane or k==prev)
            if prev is None:
                continue
            b = events[prev]
            h = b['request_id']
            cli = clients[h]
            a = auth.get(h)
            r.check(b['server_session_after_id']==e['server_session_before_id']
                    and b['received_s']<=cli['time_s']<=t)
            issued = bool(a and a['success'])
            if a:
                r.check(a['received_s']<=b['received_s'] and issued==(h in rot))
            if issued:
                rr=rot[h]
                r.check(rr['after_session_id']==e['server_session_before_id']
                        and rr['before_session_id']==b['server_session_before_id']
                        and rr['target_scope_id']==b['target'] and rr['time_s']<=a['received_s'])
            if lane:
                r.check(tie==(t==b['received_s']))
            for name in ['truth_order'] + (['bound','bound_'+ref[2]] if lane else []) + (
                    ['bound_full'] if lane and i in r.cap.FULL else []) + (
                    ['six_q'+str(state)] if j in focus else []):
                out[name].update(n=1,http_equal=int(t==b['received_s']),
                    client_equal=int(t==cli['time_s']),auth=int(a is not None),
                    auth_equal=int(bool(a and a['received_s']==t)),
                    issued=int(issued),issued_equal=int(issued and a['received_s']==t),
                    rotation_equal=int(issued and rot[h]['time_s']==t),
                    issued_client_equal=int(issued and cli['time_s']==t))
            if lane and tie and issued:
                r.check(a['received_s']==t==cli['time_s']==rot[h]['time_s'])
                out['issued_tied'].update(n=1,right=int(registered==q),
                    uncertain_strict=int(strict==63),positive=int(ref[0]<ref[1]),
                    routine=int(ref[2]=='legit'))
            if j in focus:
                r.check((state==0 and issued and use=='first') or
                        (state==3 and use=='later' and route(b)=='C' and b['status']==200))
                ranges['q'+str(state)+'/previous_ms'].append(1000*(t-b['received_s']))
        for q,x,y,_ in edges:
            if q!=3:
                continue
            variants={'326C':(base[5*x+1],base[5*y+1]),
                      '329':(older['physical/all'][x],older['physical/all'][y]),
                      '329N':(older['physical/none'][x],older['physical/none'][y])}
            for name, frozen_row in [('pool',pool),('any',masks)]:
                for n,label in enumerate(['','_strict','_reset','_hidden']):
                    variants[name+label]=(frozen_row[8*x+n],frozen_row[8*y+n])
            for n,pair in variants.items():
                out['pairs/'+n][str(pair)]+=1
    r.check(out['all']['n']==6088 and out['six']['n']==6)
    return dict(counts=out, sorted_intervals={k:sorted(v) for k,v in ranges.items()})


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
