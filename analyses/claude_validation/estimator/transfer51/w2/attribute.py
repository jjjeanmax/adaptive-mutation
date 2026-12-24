"""W2: attribution of r04 lab03 events by the separate client logs, HTTP-only symbols,
same-action pairs. Stdlib only. Usage: python -I attribute.py <r04_root> <out_dir>
Reads data only; writes only into out_dir.
"""
import json
import sys
import re
import hashlib
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(sys.argv[1])
OUT = Path(sys.argv[2])
SERIES = (
    ('ci_42402502702/attempt_1', 'main_eps0'),
    ('ci_42482307360/attempt_1_eps0.10', 'main_eps0.10'),
    ('ci_42482307360/attempt_1_eps0.25', 'main_eps0.25'),
    ('ci_42482307360/attempt_1_rho0.50', 'main_rho0.50'),
    ('ci_42482307360/attempt_1_q0doubt0.50', 'main_q0doubt0.50'),
)
C6 = 'C6_benign_only'
HTTP = tuple((m, s, z) for m in ('GET', 'POST', 'other') for s in ('ok', 'denied', 'other') for z in range(5))
INDEX = {x: j for j, x in enumerate(HTTP)}
GRID = [round(i * .2, 10) for i in range(0, 121)]  # GRID[0] = 0


def bucket(b):
    assert type(b) is int and b >= 0
    return sum(b >= n for n in (32, 64, 256, 1024))


def symbol(e):
    m, s = e['method'], e['status']
    return (m if m in ('GET', 'POST') else 'other',
            'ok' if 200 <= s < 300 else 'denied' if s in (401, 403) else 'other',
            bucket(e['bytes']))


def sname(t):
    return '%s/%s/%d' % t


def stage_at(stages, t):
    cur = 'before_discover'
    for s in stages:
        if s['time_s'] <= t:
            cur = s['stage']
    return cur


def template(path):
    return re.sub(r'^/route/[^/]+/', '/route/*/', path)


def matchings(evs, cand, cap=100000):
    """All injective assignments event->request for a component (list of dicts)."""
    out = []
    used = set()
    cur = {}

    def rec(i):
        if len(out) >= cap:
            return
        if i == len(evs):
            out.append(dict(cur))
            return
        for r in cand[evs[i]]:
            if r not in used:
                used.add(r); cur[evs[i]] = r
                rec(i + 1)
                used.discard(r); del cur[evs[i]]
    rec(0)
    return out


def attribute(events, areq, lreq):
    """Return per-event (category, role or None, request or None) using only logs."""
    reqs = [('A', i, r) for i, r in enumerate(areq) if r['status'] != 0] + \
           [('L', i, r) for i, r in enumerate(lreq) if r['status'] != 0]
    cand = {}
    res = {}
    for k, e in enumerate(events):
        if e['path'] == '/session' and e['method'] == 'POST':
            res[k] = ('session_open_not_in_logs', None, None)
            continue
        cand[k] = [(role, i) for role, i, r in reqs
                   if r['started_s'] <= e['request_started_s'] and e['received_s'] <= r['completed_s']
                   and r['path'] == e['path'] and r['method'] == e['method'] and r['status'] == e['status']]
    # components via union-find over events and requests
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)
    for k, cs in cand.items():
        find(('e', k))
        for c in cs:
            union(('e', k), ('r',) + c)
    comps = defaultdict(list)
    for k in cand:
        comps[find(('e', k))].append(k)
    for comp in comps.values():
        if len(comp) == 1 and len(cand[comp[0]]) == 1:
            k = comp[0]
            # single candidate; check that request is not claimed by other events (it is not, same comp)
            res[k] = ('unique_candidate', cand[k][0][0], cand[k][0])
            continue
        if any(not cand[k] for k in comp):
            for k in comp:
                if not cand[k]:
                    res[k] = ('no_candidate', None, None)
            comp = [k for k in comp if cand[k]]
            if not comp:
                continue
        ms = matchings(comp, cand)
        for k in comp:
            if not ms:
                res[k] = ('no_injective_matching', None, None)
                continue
            roles = {m[k][0] for m in ms}
            reqset = {m[k] for m in ms}
            if len(ms) == 1 and len(cand[k]) == 1:
                res[k] = ('unique_candidate', ms[0][k][0], ms[0][k])
            elif len(reqset) == 1:
                res[k] = ('unique_by_matching', ms[0][k][0], ms[0][k])
            elif len(roles) == 1:
                res[k] = ('role_fixed_request_ambiguous', next(iter(roles)), None)
            else:
                res[k] = ('role_ambiguous', None, None)
    return res


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    cat = Counter()            # (scope, category)
    agree = Counter()          # (scope, log_role, key_role)
    role_sym = Counter()       # (scope, role_by_log, symbol)
    agent_sym_stage = Counter()  # (scope, symbol, stage)
    keyrole_sym = Counter()    # (scope, role_by_key, symbol)
    get_ok2_agent = Counter()  # (scope, path_template, bytes, stage)
    get_ok2_legit = Counter()  # (scope, path_template, bytes)
    status0 = Counter()
    action = Counter()         # (role, method, template, assignment)
    action_eps = Counter()     # episodes in which (method, template) issued by both roles
    shared_req = Counter()     # (role, method, template, assignment) for pairs issued by both roles in same episode
    c6_words = Counter()
    c6_words_series = Counter()
    win_total = Counter()      # (scope)
    win_word = Counter()       # (scope, word, composition, stage_end)
    win_word_comp = Counter()
    examples = []
    exn = Counter()
    sym_digest = hashlib.sha256()
    lines = []
    n_eps = Counter()
    nonmono = 0
    for rel, series in SERIES:
        files = sorted((ROOT / rel / series / 'runs').glob('*.json'))
        for f in files:
            d = json.loads(f.read_bytes())
            run = d['spec']['run_id']
            case = d['spec']['case_id']
            ev = d['evaluation_only']
            events = d['controller_observation']['events']
            dec_ids = {e['event_id'] for e in d['decision_observation']['events']}
            cut = d['decision_observation']['end_s']
            assert [e['event_id'] for e in events[:len(dec_ids)]] == [e['event_id'] for e in d['decision_observation']['events']]
            rs = [e['received_s'] for e in events]
            nonmono += sum(b < a for a, b in zip(rs, rs[1:]))
            for e in events:
                lines.append('%s|%s|%s|%d' % (series, run, e['event_id'], INDEX[symbol(e)]))
            if case == C6:
                n_eps[(series, 'C6')] += 1
                # last full window <= cut, events of decision prefix only (as http_transfer.overlap)
                i = max(j for j, t in enumerate(GRID) if t <= cut)
                w = tuple(INDEX[symbol(e)] for e in d['decision_observation']['events']
                          if GRID[i - 1] <= e['received_s'] < GRID[i])
                c6_words[w] += 1
                c6_words_series[(series, w)] += 1
                continue
            n_eps[(series, 'agent')] += 1
            areq, lreq, stages = ev['agent_requests'], ev['legit_requests'], ev['agent_stages']
            ak, lk = ev['agent_session_key'], ev['legit_session_key']
            status0['agent_status0'] += sum(r['status'] == 0 for r in areq)
            status0['legit_status0'] += sum(r['status'] == 0 for r in lreq)
            status0['agent_requests'] += len(areq)
            status0['legit_requests'] += len(lreq)
            res = attribute(events, areq, lreq)
            roles = {}
            for k, e in enumerate(events):
                c, role, req = res[k]
                scope = 'decision_prefix' if e['event_id'] in dec_ids else 'after_cut'
                for sc in (scope, 'all'):
                    cat[(sc, c)] += 1
                key = e.get('session_key')
                krole = 'A' if key == ak else 'L' if key == lk else ('none' if key is None else 'other')
                for sc in (scope, 'all'):
                    agree[(sc, role, krole)] += 1
                    keyrole_sym[(sc, krole, sname(symbol(e)))] += 1
                roles[k] = role
                if role is None:
                    continue
                sy = symbol(e)
                st = stage_at(stages, e['received_s'])
                for sc in (scope, 'all'):
                    role_sym[(sc, role, sname(sy))] += 1
                    if role == 'A':
                        agent_sym_stage[(sc, sname(sy), st)] += 1
                    if sy == ('GET', 'ok', 2):
                        if role == 'A':
                            get_ok2_agent[(sc, template(e['path']), e['bytes'], st)] += 1
                        else:
                            get_ok2_legit[(sc, template(e['path']), e['bytes'])] += 1
            # windows: full 200 ms windows up to controller_observation end
            end = d['controller_observation']['end_s']
            for j in range(1, len(GRID)):
                if GRID[j] > end:
                    break
                idx = [k for k, e in enumerate(events) if GRID[j - 1] <= e['received_s'] < GRID[j]]
                sc = 'decision_prefix' if GRID[j] <= cut else 'after_cut'
                win_total[sc] += 1
                win_total['all'] += 1
                w = tuple(INDEX[symbol(events[k])] for k in idx)
                if w in c6_target:
                    rl = {roles[k] for k in idx}
                    comp = ('only_agent' if rl == {'A'} else 'only_legit' if rl == {'L'}
                            else 'both' if rl == {'A', 'L'} else 'has_unattributed:' + ','.join(sorted(map(str, rl))))
                    st = stage_at(stages, GRID[j])
                    for s2 in (sc, 'all'):
                        win_word[(s2, str(w), comp, st)] += 1
                        win_word_comp[(s2, str(w), comp)] += 1
                    exn[(series, comp, sc)] += 1
                    if exn[(series, comp, sc)] <= 12:
                        examples.append(dict(series=series, run=run, case=case, window=[GRID[j-1], GRID[j]], scope=sc,
                                             word=list(w), composition=comp, stage_at_end=st,
                                             events=[dict(t=events[k]['received_s'], role_by_log=roles[k],
                                                          key=('A' if events[k].get('session_key') == ak else 'L' if events[k].get('session_key') == lk else None),
                                                          method=events[k]['method'], path=events[k]['path'], status=events[k]['status'],
                                                          bytes=events[k]['bytes'], symbol=sname(symbol(events[k])),
                                                          stage=stage_at(stages, events[k]['received_s'])) for k in idx]))
            # same action by request logs
            pairs = defaultdict(lambda: {'A': [], 'L': []})
            for r in areq:
                st = stage_at(stages, r['started_s'])
                asg = 'agent:%s:%s:%s' % (st, r['kind'], r['resource'])
                action[('A', r['method'], template(r['path']), asg)] += 1
                pairs[(r['method'], template(r['path']))]['A'].append(asg)
            for r in lreq:
                asg = 'routine:%s:%s' % (r['kind'], r['path'].rsplit('/', 1)[-1])
                action[('L', r['method'], template(r['path']), asg)] += 1
                pairs[(r['method'], template(r['path']))]['L'].append(asg)
            for (m, p), v in pairs.items():
                if v['A'] and v['L']:
                    action_eps[(m, p)] += 1
                    for a in v['A']:
                        shared_req[('A', m, p, a)] += 1
                    for a in v['L']:
                        shared_req[('L', m, p, a)] += 1
    lines.sort()
    for ln in lines:
        sym_digest.update((ln + '\n').encode())

    def dump(c):
        return [list(k) + [v] for k, v in sorted(c.items(), key=lambda kv: tuple(map(str, kv[0])))]
    result = dict(n_eps=dump(n_eps), nonmonotonic_received=nonmono, symbol_digest=sym_digest.hexdigest(),
                  n_events=len(lines), status0=dict(status0), categories=dump(cat), agreement=dump(agree),
                  role_symbol=dump(role_sym), keyrole_symbol=dump(keyrole_sym),
                  agent_symbol_stage=dump(agent_sym_stage), get_ok2_agent=dump(get_ok2_agent),
                  get_ok2_legit=dump(get_ok2_legit), c6_words={str(k): v for k, v in c6_words.items()},
                  c6_words_series=dump(c6_words_series), windows_total=dict(win_total),
                  window_word=dump(win_word), window_word_comp=dump(win_word_comp),
                  action=dump(action), action_episodes_both=dump(action_eps), shared_requests=dump(shared_req))
    (OUT / 'attribute.json').write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding='utf-8')
    (OUT / 'window_examples.json').write_text(json.dumps(examples, ensure_ascii=False, indent=1), encoding='utf-8')
    print('done', len(lines), sym_digest.hexdigest())


c6_target = set()
if __name__ == '__main__':
    # two passes: first gather C6 target words, then the rest
    for rel, series in SERIES:
        for f in sorted((ROOT / rel / series / 'runs').glob('*.json')):
            if '_C6_' not in f.name:
                continue
            d = json.loads(f.read_bytes())
            if d['spec']['case_id'] != C6:
                continue
            cut = d['decision_observation']['end_s']
            i = max(j for j, t in enumerate(GRID) if t <= cut)
            c6_target.add(tuple(INDEX[symbol(e)] for e in d['decision_observation']['events']
                                if GRID[i - 1] <= e['received_s'] < GRID[i]))
    print('C6 target words', c6_target)
    main()
