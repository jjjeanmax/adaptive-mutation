import json, sys, glob, os, collections as C
fs = sorted(glob.glob(os.path.join(sys.argv[1], '**', 'runs', '*.json'), recursive=True))
c = C.Counter(); src = C.Counter(); keyless = 0; nev = 0; eokeys = C.Counter()
for f in fs:
    d = json.load(open(f, encoding='utf-8')); c['runs'] += 1
    eo = d.get('evaluation_only', {})
    for k in eo: eokeys[k] += 1
    if eo.get('agent_session_key'): c['agent_key'] += 1
    if eo.get('legit_session_key'): c['legit_key'] += 1
    if 'frozen_shadow' in d: c['frozen_shadow'] += 1
    for e in d['controller_observation']['events']:
        nev += 1; src[e.get('source')] += 1
        if not e.get('session_key'): keyless += 1
    c['goal_keys'] += 'goal_attained' in d.get('outcomes', {})
print(dict(c), dict(src), 'keyless', keyless, '/', nev, dict(eokeys))
