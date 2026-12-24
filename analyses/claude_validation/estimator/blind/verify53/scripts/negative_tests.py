"""Probe blind_windows/blind_review in the personal copy. Run: python -I negative_tests.py <LAB dir>."""
import copy, hashlib, json, sys, traceback
from pathlib import Path
LAB = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(LAB))
from phase_replay.blind_windows import predict, MODELS, pack, digest
from phase_replay.blind_review import review

S, T = '0dc55766ba21', '9a55bbd6f342'
FLAGS = {'http': True, 'auth': True, 'flow': True}
EV = {"source": "http", "occurred_ns": 15000000, "received_ns": 17000000, "method": "GET", "status": 200, "bytes": 410}

def line(window, events, sources=FLAGS, s=S, t=T, extra=None):
    row = {"session": s, "task": t, "window": window, "sources": sources, "events": events}
    if extra: row.update(extra)
    return (json.dumps(row, separators=(',', ':')) + '\n').encode()

def plan_for(obs, windows=1, models=MODELS, s=S, t=T):
    p = {"version": "blind-windows/1", "models": models, "observation_sha256": digest(obs),
         "tasks": [{"session": s, "task": t, "windows": windows}]}
    return (json.dumps(p, separators=(',', ':')) + '\n').encode()

def run(name, obs, plan=None, pin=None, windows=1):
    plan = plan if plan is not None else plan_for(obs, windows)
    pin = pin if pin is not None else digest(plan)
    try:
        out = predict(plan, pin, obs)
        rows = json.loads(out)['rows']
        summ = [(r['window'], {k: (v['possible'] if len(v['possible']) == 1 else 'all6', v['reason']) for k, v in r['answers'].items()}) for r in rows]
        print(f'{name}: ACCEPTED {summ}')
        return out
    except Exception as e:
        print(f'{name}: REJECTED {type(e).__name__}: {e}')

def ev(**kw):
    d = dict(EV); d.update(kw); return d

base = line(1, [EV])
run('T00 example', base)
msg53 = {'ordered': 'bc7c054af8c8a02e3dc9a928e8ed8bd61145a51c878e86f6f440dc7f73b31d89',
         'background': '02c0d0105fb3933463031b7334d4681f3b6c136a941b702fca15f3a20b81a7f4'}
run('T01 plan.models = hashes of message 53 (weights files)', base, plan_for(base, models=msg53))
run('T02 plan.models swapped', base, plan_for(base, models={'ordered': MODELS['background'], 'background': MODELS['ordered']}))
run('T03 plan.models only ordered', base, plan_for(base, models={'ordered': MODELS['ordered']}))
up = {k: v.upper() for k, v in MODELS.items()}
run('T04 plan.models upper-case hex', base, plan_for(base, models=up))
run('T05 wrong plan pin', base, pin='0' * 64)
run('T06 observation sha mismatch', base, plan_for(line(1, [])))
run('T07 received_ns = 200000000 in window 1', line(1, [ev(received_ns=200000000)]))
run('T08 received_ns = 199999999 in window 1', line(1, [ev(received_ns=199999999)]))
run('T09 received_ns = 0, occurred 0 in window 1', line(1, [ev(received_ns=0, occurred_ns=0)]))
run('T10 window2 event at 200000000', line(1, []) + line(2, [ev(received_ns=200000000, occurred_ns=0)]), windows=2)
run('T11 window2 event at 199999999', line(1, []) + line(2, [ev(received_ns=199999999)]), windows=2)
run('T12 occurred > received', line(1, [ev(occurred_ns=18000000)]))
run('T13 occurred negative', line(1, [ev(occurred_ns=-1)]))
run('T14 extra field url', line(1, [ev(url='x')]))
d = dict(EV); del d['bytes']
run('T15 http without bytes', line(1, [d]))
run('T16 method PUT', line(1, [ev(method='PUT')]))
run('T17 status as string', line(1, [ev(status='200')]))
run('T18 status 700', line(1, [ev(status=700)]))
run('T19 bytes negative', line(1, [ev(bytes=-1)]))
run('T20 bytes float', line(1, [ev(bytes=1.0)]))
run('T21 auth success int', line(1, [{"source": "auth", "occurred_ns": 1, "received_ns": 2, "success": 1}]))
run('T22 auth success bool', line(1, [{"source": "auth", "occurred_ns": 1, "received_ns": 2, "success": True}]))
run('T23 flow with bytes', line(1, [{"source": "flow", "occurred_ns": 1, "received_ns": 2, "bytes": 5}]))
run('T24 http event while http flag false', line(1, [EV], sources={'http': False, 'auth': True, 'flow': True}))
obs = line(1, [], sources={'http': False, 'auth': True, 'flow': True}) + b''.join(line(k, []) for k in range(2, 7))
run('T25 http missing in window1, then 5 empty windows', obs, windows=6)
run('T26 unordered events', line(1, [ev(received_ns=17000000), ev(received_ns=16000000, occurred_ns=1)]))
run('T27 equal receive times', line(1, [ev(), ev()]))
run('T28 window gap 1,3', line(1, []) + line(3, []), windows=3)
run('T29 fewer windows than plan', line(1, []), windows=2)
run('T30 BOM', b'\xef\xbb\xbf' + base)
run('T31 alias 11 chars', line(1, [], s='0dc55766ba2'), plan_for(line(1, [], s='0dc55766ba2'), s='0dc55766ba2'))
run('T32 alias upper-case', line(1, [], s='0DC55766BA21'), plan_for(line(1, [], s='0DC55766BA21'), s='0DC55766BA21'))
run('T33 sources missing flow', line(1, [], sources={'http': True, 'auth': True}))
run('T34 extra row field label', line(1, [], extra={'label': 3}))
run('T35 duplicate key', base.replace(b'"window":1', b'"window":1,"window":1'))
run('T36 source flag as 1', line(1, [], sources={'http': 1, 'auth': True, 'flow': True}))
run('T37 occurred before window start (window 2)', line(1, []) + line(2, [ev(received_ns=250000000, occurred_ns=5)]), windows=2)
run('T38 CRLF line ending', base.replace(b'\n', b'\r\n'))
run('T39 empty trailing line', base + b'\n')

print('--- review (labels) ---')
def labels(spans, s=S, t=T):
    return (json.dumps({"session": s, "task": t, "intervals": [dict(start_ns=a, stop_ns=b, phase=q) for a, b, q in spans]}, separators=(',', ':')) + '\n').encode()

def rv(name, obs, windows, lab, mutate=None):
    plan = plan_for(obs, windows)
    out = predict(plan, digest(plan), obs)
    if mutate:
        out = mutate(out)
    try:
        r = review(plan, digest(plan), out, digest(out), lab, digest(lab))
        t = r['tasks'][0]
        conf = r['results']['ordered']['confusion']
        rows = {q: conf[q] for q in range(6) if any(conf[q])}
        print(f"{name}: ACCEPTED unlabelled={t['unlabelled']} changes={t['changes']} without_opportunity={t['without_opportunity']} "
              f"no_prior_cut={t['no_prior_cut']} eligible={t['eligible_pairs']} hits={dict(t['hits_by_cut_250ms'])} ordered_rows={rows}")
        return r
    except Exception as e:
        print(f'{name}: REJECTED {type(e).__name__}: {e}')

E2 = b''.join(line(k, []) for k in (1, 2))
rv('R01 change exactly at 200000000 (1->2), 2 windows', E2, 2, labels([(0, 200000000, 1), (200000000, 400000000, 2)]))
rv('R02 change at 150000000 (1->2), 2 windows', E2, 2, labels([(0, 150000000, 1), (150000000, 400000000, 2)]))
rv('R03 change at 200000001 (1->2), 2 windows', E2, 2, labels([(0, 200000001, 1), (200000001, 400000000, 2)]))
rv('R04 gap in labels', E2, 2, labels([(0, 100, 1), (200, 400000000, 2)]))
rv('R05 labels short of end', E2, 2, labels([(0, 300000000, 1)]))
rv('R06 overlap', E2, 2, labels([(0, 250000000, 1), (200000000, 400000000, 2)]))
rv('R07 split same phase (merge)', E2, 2, labels([(0, 100000000, 1), (100000000, 400000000, 1)]))
rv('R08 phase 6', E2, 2, labels([(0, 400000000, 6)]))
rv('R09 null between known (1,null,2)', E2, 2, labels([(0, 150000000, 1), (150000000, 250000000, None), (250000000, 400000000, 2)]))
E5 = b''.join(line(k, []) for k in range(1, 6))
rv('R10 change at 300 ms (0->2), 5 windows', E5, 5, labels([(0, 300000000, 0), (300000000, 1000000000, 2)]))
rv('R11 change at 900 ms (1->3), 5 windows (end)', E5, 5, labels([(0, 900000000, 1), (900000000, 1000000000, 3)]))
rv('R12 change at 100 ms (0->2), no prior cut', E5, 5, labels([(0, 100000000, 0), (100000000, 1000000000, 2)]))
def tamper(out):
    d = json.loads(out); d['rows'][0]['answers']['ordered']['possible'] = [0, 1]; d['rows'][0]['answers']['ordered']['reason'] = 'uncertain'
    return pack(d)
rv('R13 answers with two-phase set (consistent sha)', E2, 2, labels([(0, 400000000, 1)]), tamper)
