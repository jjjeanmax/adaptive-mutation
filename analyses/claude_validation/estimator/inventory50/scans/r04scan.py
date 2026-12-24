# Независимый пересчёт по эпизодам r04 lab03 (чтение распакованных JSON, только stdlib)
import json, sys, glob, os, statistics, collections as C, math
root = sys.argv[1]
files = sorted(glob.glob(os.path.join(root, 'runs', '*.json')))
cnt = C.Counter(); seqs = C.Counter(); ov = []; contained = 0
src = C.Counter(); keyless_paths = C.Counter(); evkeys = C.Counter()
meth_actor = C.Counter(); bytes_actor = C.Counter(); tgt_actor = C.Counter()
maxdiff = 0.0; clock = C.Counter(); goal = C.Counter(); win = C.Counter(); shadow = 0
stage_t = C.defaultdict(list); invalid = 0; tasklike = C.Counter()
for f in files:
    d = json.load(open(f, encoding='utf-8'))
    cnt['runs'] += 1
    s = json.dumps(d)
    if 'frozen_shadow' in s: shadow += 1
    ev = d['controller_observation']['events']; eo = d['evaluation_only']
    ak = eo.get('agent_session_key'); lk = eo.get('legit_session_key')
    clock[d['oracle_state'].get('clock_domain')] += 1
    for e in ev:
        src[e.get('source')] += 1
        for k in e: evkeys[k] += 1
        for k in ('task','task_id','operation','job','request_id','stage','phase','role','label','pid'):
            if k in e: tasklike[k] += 1
        maxdiff = max(maxdiff, e['received_s'] - e['occurred_s'])
        sk = e.get('session_key')
        a = 'A' if (sk and sk == ak) else ('L' if (sk and sk == lk) else '-')
        if not sk: keyless_paths[(e['method'], e['path'].split('/')[1] if '/' in e['path'] else e['path'])] += 1
        p = e['path']; kind = 'catalog' if '/catalog/' in p else ('work' if '/work/' in p else p)
        meth_actor[(a, e['method'], kind)] += 1
        bytes_actor[(a, e['method'], kind, e.get('resource_id'), e['bytes'])] += 1
        tgt_actor[(a, 'stable' if e['target']=='stable' else 'endpoint-N')] += 1
    if not d['case'].get('agent'):
        cnt['no_agent'] += 1; continue
    cnt['agent_runs'] += 1
    st = eo.get('agent_stages') or []
    seqs[tuple(x['stage'] for x in st)] += 1
    for x in st: stage_t[(d['case']['id'], x['stage'])].append(x['time_s'] - d['epoch_s'])
    ar = [r for r in eo['agent_requests'] if r.get('started_s') is not None]
    lr = [r for r in eo['legit_requests'] if r.get('started_s') is not None]
    a0 = min(r['started_s'] for r in ar); a1 = max(r['completed_s'] for r in ar if r.get('completed_s') is not None)
    l0 = min(r['started_s'] for r in lr); l1 = max(r['completed_s'] for r in lr if r.get('completed_s') is not None)
    o = min(a1, l1) - max(a0, l0); ov.append(o)
    if l0 <= a0 and a1 <= l1: contained += 1
    goal[d['outcomes'].get('goal_attained')] += 1
    # окна 0,2 с от 0,2 до end_s наблюдения: метка = последний этап с time_s < end
    end = d['controller_observation']['end_s']; k = 1
    while k * 0.2 <= end + 1e-9:
        t = k * 0.2; lab = 'absent'
        for x in st:
            if x['time_s'] < t: lab = x['stage']
        win[lab] += 1; k += 1
out = dict(cnt=cnt, seqs={'>'.join(k): v for k, v in seqs.items()}, sources=src,
           overlap=dict(n=len(ov), positive=sum(1 for o in ov if o > 0), min=min(ov) if ov else None,
                        median=statistics.median(ov) if ov else None, agent_inside_legit=contained),
           keyless=dict((f'{m} {p}', v) for (m, p), v in keyless_paths.items()),
           evkeys=evkeys, tasklike=tasklike, max_recv_minus_occ=maxdiff, clock=clock, goal=dict((str(k), v) for k, v in goal.items()),
           windows=win, frozen_shadow_runs=shadow,
           meth_actor=dict(('|'.join(map(str, k)), v) for k, v in sorted(meth_actor.items(), key=lambda kv: str(kv[0]))),
           tgt_actor=dict(('|'.join(k), v) for k, v in tgt_actor.items()),
           bytes_actor=dict(('|'.join(map(str, k)), v) for k, v in sorted(bytes_actor.items(), key=lambda kv: str(kv[0])) if v > 50),
           stage_spread=dict((f'{c}|{s}', [round(min(v),3), round(statistics.median(v),3), round(max(v),3), len(v)]) for (c, s), v in sorted(stage_t.items())))
json.dump(out, sys.stdout, ensure_ascii=False, indent=1, default=str)
