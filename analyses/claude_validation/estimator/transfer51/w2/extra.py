"""W2 supplementary counts: role-ambiguous events by path/stage; last full window before the cut in agent
episodes; (2,2) windows by case; per-series agreement. Usage: python -I extra.py <r04_root> <out_dir>"""
import sys
import json
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent))
import attribute as A  # noqa: E402

ROOT, OUT = Path(sys.argv[1]), Path(sys.argv[2])
amb = Counter()
amb_pairs = Counter()
last_word = Counter()
last_word22 = Counter()
w22_case = Counter()
agree_series = Counter()
amb_examples = []
first_slot = Counter()
for rel, series in A.SERIES:
    for f in sorted((ROOT / rel / series / 'runs').glob('*.json')):
        d = json.loads(f.read_bytes())
        case = d['spec']['case_id']
        if case == A.C6:
            continue
        ev = d['evaluation_only']
        events = d['controller_observation']['events']
        cut = d['decision_observation']['end_s']
        stages = ev['agent_stages']
        ak, lk = ev['agent_session_key'], ev['legit_session_key']
        res = A.attribute(events, ev['agent_requests'], ev['legit_requests'])
        roles = {}
        for k, e in enumerate(events):
            c, role, _ = res[k]
            roles[k] = role
            key = e.get('session_key')
            krole = 'A' if key == ak else 'L' if key == lk else None
            agree_series[(series, c, role, krole)] += 1
            if c == 'role_ambiguous':
                st = A.stage_at(stages, e['received_s'])
                amb[(e['method'], A.template(e['path']), e['status'], e['bytes'], krole, st)] += 1
                if len(amb_examples) < 6 and krole == 'A':
                    amb_examples.append(dict(series=series, run=d['spec']['run_id'], t=e['received_s'],
                                             request_started_s=e['request_started_s'], path=e['path'], bytes=e['bytes'],
                                             stage=st))
        # ambiguous pairs: per episode count of ambiguous events
        n_amb = sum(1 for k in res if res[k][0] == 'role_ambiguous')
        amb_pairs[(n_amb,)] += 1
        # last full window before the cut (as http_transfer.overlap for C6)
        i = max(j for j, t in enumerate(A.GRID) if t <= cut)
        idx = [k for k, e in enumerate(d['decision_observation']['events'])
               if A.GRID[i - 1] <= e['received_s'] < A.GRID[i]]
        w = tuple(A.INDEX[A.symbol(events[k])] for k in idx)
        rl = {roles[k] for k in idx}
        comp = ('only_agent' if rl == {'A'} else 'only_legit' if rl == {'L'} else 'both' if rl == {'A', 'L'}
                else 'other:' + ','.join(sorted(map(str, rl))))
        st = A.stage_at(stages, A.GRID[i])
        last_word[(series, str(w) == '(2, 2)')] += 1
        if w == (2, 2):
            last_word22[(case, comp, st)] += 1
        # (2,2) windows by case over the whole episode
        end = d['controller_observation']['end_s']
        for j in range(1, len(A.GRID)):
            if A.GRID[j] > end:
                break
            idx = [k for k, e in enumerate(events) if A.GRID[j - 1] <= e['received_s'] < A.GRID[j]]
            if tuple(A.INDEX[A.symbol(events[k])] for k in idx) == (2, 2):
                rl = {roles[k] for k in idx}
                comp = 'only_legit' if rl == {'L'} else 'other'
                w22_case[(case, comp, A.stage_at(stages, A.GRID[j]), A.GRID[j] <= cut)] += 1


def dump(c):
    return [list(k) + [v] for k, v in sorted(c.items(), key=lambda kv: tuple(map(str, kv[0])))]


out = dict(ambiguous=dump(amb), ambiguous_per_episode=dump(amb_pairs), last_window_is_22=dump(last_word),
           last_window_22_detail=dump(last_word22), w22_by_case=dump(w22_case), agree_series=dump(agree_series),
           amb_examples=amb_examples)
(OUT / 'extra.json').write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding='utf-8')
for k, v in out.items():
    print('==', k)
    for x in v:
        print(x)
