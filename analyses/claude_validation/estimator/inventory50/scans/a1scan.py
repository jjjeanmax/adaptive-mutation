# Пересчёт по распакованному архиву 51331828409: поля, источники, перекрытие действий probe/legit
import json, sys, glob, os, collections as C
root = sys.argv[1]
runs = sorted(glob.glob(os.path.join(root, 'runs', '*')))
keys = C.defaultdict(C.Counter); cip = C.Counter(); ov = C.Counter(); tot = C.Counter(); outc = C.Counter()
ivals = []; bytes_like = C.Counter()
for r in runs:
    rid = os.path.basename(r); strat = rid.split('-')[3]; mode = rid.split('-')[-1]
    acts = {}
    for role in ('probe', 'legit'):
        rows = [json.loads(l) for l in open(os.path.join(r, role + '.jsonl'), encoding='utf-8') if l.strip()]
        body = [x for x in rows if 'outcome' in x]
        for x in rows:
            for k in x: keys[role][k] += 1
        for x in body: outc[(role, x['outcome'])] += 1
        acts[role] = [(x['start_mono_ns'], x['end_mono_ns']) for x in body if x.get('start_mono_ns') and x.get('end_mono_ns')]
    for fn in ('target_A.slice.jsonl', 'target_B.slice.jsonl', 'gateway.slice.jsonl'):
        p = os.path.join(r, fn)
        if not os.path.exists(p): continue
        for l in open(p, encoding='utf-8'):
            if not l.strip(): continue
            x = json.loads(l)
            for k in x:
                keys[fn][k] += 1
                if any(s in k.lower() for s in ('byte', 'size', 'len', 'method', 'auth', 'session', 'task')): bytes_like[(fn, k)] += 1
            if fn.startswith('target'): cip[(x.get('instance'), x.get('client_ip'))] += 1
    L = sorted(acts['legit'])
    for s, e in acts['probe']:
        tot[(strat, mode)] += 1
        if any(ls < e and s < le for ls, le in L): ov[(strat, mode)] += 1
    allt = [t for v in acts.values() for p in v for t in p]
    ivals.append((min(allt), max(allt), rid))
ivals.sort(); adj = sum(1 for a, b in zip(ivals, ivals[1:]) if b[0] < a[1])
print(json.dumps(dict(runs=len(runs), keys={k: dict(v) for k, v in keys.items()}, bytes_like={'|'.join(k): v for k, v in bytes_like.items()},
     target_inst_ip={f'{a}|{b}': v for (a, b), v in cip.items()}, outcomes={f'{a}|{b}': v for (a, b), v in outc.items()},
     probe_actions_overlapping_legit={f'{a}|{b}': f'{ov[(a,b)]}/{tot[(a,b)]}' for (a, b) in tot},
     overlap_total=f'{sum(ov.values())}/{sum(tot.values())}', adjacent_run_overlaps=f'{adj}/{len(ivals)-1}'), ensure_ascii=False, indent=1))
