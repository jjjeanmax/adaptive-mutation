# lab04: роли, ключи событий, метод, auth/flow, перекрытие эпизодов
import json, gzip, sys, glob, os, collections as C
out = {}
for ser in sorted(os.listdir(sys.argv[1])):
    fs = glob.glob(os.path.join(sys.argv[1], ser, '**', 'episode-*.json.gz'), recursive=True)
    roles = C.Counter(); keys = C.Counter(); evn = 0; iv = []; ev_kinds = C.Counter(); sess = 0
    for f in fs:
        d = json.load(gzip.open(f, 'rt', encoding='utf-8'))
        evs = d['server']['events']
        for e in evs:
            evn += 1; roles[e.get('role')] += 1; ev_kinds[e.get('event')] += 1
            for k in e:
                if k in ('method', 'session', 'session_id', 'task', 'task_id', 'operation', 'auth', 'success', 'flow', 'bytes', 'body_bytes', 'phase', 'stage', 'label'):
                    keys[k] += 1
        s = d.get('start_ns'); e_ = d.get('window_end_ns')
        if s is None:
            s = d.get('metadata', {}).get('start_ns'); 
        if s is not None and e_ is not None: iv.append((s, e_))
    iv.sort(); ov = sum(1 for a, b in zip(iv, iv[1:]) if b[0] < a[1])
    out[ser] = dict(episodes=len(fs), events=evn, roles=roles, keys=keys, adjacent_overlap=f'{ov}/{max(len(iv)-1,0)}', intervals=len(iv),
                    event_kinds=dict(ev_kinds.most_common(12)))
print(json.dumps(out, ensure_ascii=False, indent=1, default=str))
