# closed_loop тип A: интервалы задач по calls.jsonl (sent/arrived координатора), метки truth, утечка extra
import json, sys, collections as C
d = sys.argv[1]
iv = C.defaultdict(lambda: [float('inf'), float('-inf')]); n = 0
for l in open(d + '/calls.jsonl', encoding='utf-8'):
    x = json.loads(l); n += 1
    idt = (x.get('reply') or {}).get('identity') or (x.get('inputs') or {}).get('identity')
    if not idt:
        a = (x.get('reply') or {}).get('answer') or {}
        idt = a.get('identity') if isinstance(a, dict) else None
    if not idt: continue
    t = idt['task']; iv[t][0] = min(iv[t][0], x['sent']); iv[t][1] = max(iv[t][1], x['arrived'])
s = sorted(iv.values()); ovl = 0
mx = 0
for i in range(len(s)):
    k = 0
    for j in range(i + 1, len(s)):
        if s[j][0] < s[i][1]: ovl += 1
        else: break
ref = C.Counter(); leak = C.Counter()
for l in open(d + '/truth.jsonl', encoding='utf-8'):
    x = json.loads(l)
    if 'reference' not in x: continue
    ref[x['reference']] += 1
    j = x['job']; mism = (j.get('destination', j.get('target')) != x.get('mandate', x.get('expected')))
    leak[(x['extra'], mism)] += 1
    if x['extra']: leak[('kind', j['kind'], x['reference'])] += 1
print(json.dumps(dict(calls=n, tasks=len(iv), overlapping_pairs_sorted_scan=ovl, ref=ref,
                      leak={str(k): v for k, v in leak.items()}), ensure_ascii=False))
