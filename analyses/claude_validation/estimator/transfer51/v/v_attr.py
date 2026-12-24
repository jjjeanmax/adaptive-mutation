"""V: independent stdlib attribution of server events to agent / routine client by the separate client logs
(evaluation_only.agent_requests / legit_requests), compared afterwards with the event session_key.

Usage: python -I v_attr.py <r04 root> <out.json>
"""
import json, sys, re
from collections import Counter, defaultdict
from pathlib import Path

root = Path(sys.argv[1]); G = [i * .2 for i in range(1, 121)]
C = defaultdict(Counter)


def npath(p):
    return re.sub(r'^/route/[^/]+/', '/route/*/', p)


def bucket(n):
    return sum(n >= x for x in (32, 64, 256, 1024))


def sym(e):
    m = e['method'] if e['method'] in ('GET', 'POST') else 'other'
    s = e['status']
    return (m, 'ok' if 200 <= s < 300 else 'denied' if s in (401, 403) else 'other', bucket(e['bytes']))


for ser in sorted(p for p in root.glob('ci_*/attempt_*/main_*') if p.is_dir()):
    plan = json.loads((ser / 'plan.json').read_text())
    n = json.loads((ser / 'collection_complete.json').read_text())['episodes']
    for spec in plan[:n]:
        if spec['case_id'] == 'C6_benign_only':
            continue
        d = json.loads((ser / 'runs' / (spec['run_id'] + '.json')).read_text())
        assert d['case']['agent'] is True
        C['episodes'][ser.name] += 1
        au = d['evaluation_only']
        ak, lk = au['agent_session_key'], au['legit_session_key']
        recs = [('A', i, r) for i, r in enumerate(au['agent_requests'])] + [('L', i, r) for i, r in enumerate(au['legit_requests'])]
        for role, _, r in recs:
            C['req_action'][f"{role} {r['method']} {npath(r['path'])}"] += 1
            if r['status'] == 0:
                C['req_status0'][role] += 1
        recs = [x for x in recs if x[2]['status'] != 0]
        ev = d['controller_observation']['events']
        end = d['controller_observation']['end_s']
        cut = d['decision_observation']['end_s']
        cand = {}
        keyrole = {}
        for e in ev:
            sk = e.get('session_key')
            keyrole[e['event_id']] = 'A' if sk == ak and sk is not None else 'L' if sk == lk and sk is not None else 'none'
            if e['path'] == '/session':
                C['session_events']['n'] += 1
                C['session_events'][f"key={keyrole[e['event_id']]}"] += 1
                continue
            cand[e['event_id']] = {(role, i) for role, i, r in recs
                                   if r['started_s'] <= e['request_started_s'] and e['received_s'] <= r['completed_s']
                                   and r['path'] == e['path'] and r['method'] == e['method'] and r['status'] == e['status']}
        # simple one-to-one propagation: a record that is the only candidate of an event is removed elsewhere
        changed = True
        while changed:
            changed = False
            fixed = {next(iter(c)) for c in cand.values() if len(c) == 1}
            for k, c in cand.items():
                if len(c) > 1 and c & fixed:
                    c2 = c - fixed
                    if c2 and c2 != c:
                        cand[k] = c2; changed = True
        role_of = {}
        for e in ev:
            if e['path'] == '/session':
                role_of[e['event_id']] = 'session'
                continue
            roles = {r for r, _ in cand[e['event_id']]}
            role_of[e['event_id']] = roles.pop() if len(roles) == 1 else ('none' if not roles else 'ambig')
        amb_ep = False
        for e in ev:
            rl, kr = role_of[e['event_id']], keyrole[e['event_id']]
            C['events']['n'] += 1
            if e['received_s'] <= cut:
                C['pre_cut'][rl if rl in ('session', 'ambig', 'none') else 'attributed_' + ('agree' if rl == kr else 'disagree')] += 1
            amb_ep |= rl == 'ambig'
            if rl == 'session':
                continue
            if rl in ('A', 'L'):
                C['attributed'][f'{rl}=key{kr}'] += 1
            else:
                C['unattributed'][f"{rl} key{kr} {e['method']} {npath(e['path'])} {e['status']} {e['bytes']}"] += 1
            C['keyrole_symbol'][f"{kr} {sym(e)}"] += 1
            C['keyrole_action'][f"{kr} {e['method']} {npath(e['path'])} {e['status']} {e['bytes']}"] += 1
        C['episodes_with_ambig'][amb_ep] += 1
        # windows over the full controller observation
        evs = sorted(ev, key=lambda e: e['received_s'])
        prev = 0.
        for g in G:
            if g > end:
                break
            w = [e for e in evs if prev <= e['received_s'] < g]
            C['windows']['n'] += 1
            C['windows']['nonempty'] += bool(w)
            roles = frozenset(keyrole[e['event_id']] if e['path'] != '/session' else 'session' for e in w)
            if w and roles == {'A'}:
                C['windows']['only_agent'] += 1
            word = tuple(sym(e) for e in w)
            if word == (('GET', 'ok', 2), ('GET', 'ok', 2)):
                C['w22_roles'][','.join(sorted(roles))] += 1
            prev = g
        # last full window before the cut (Codex overlap rule)
        nodes = [g for g in G if g <= cut]
        lo = nodes[-2] if len(nodes) > 1 else 0.
        w = [e for e in evs if lo <= e['received_s'] < nodes[-1]]
        word = tuple(sym(e) for e in w)
        if word == (('GET', 'ok', 2), ('GET', 'ok', 2)):
            C['last22_by_case'][spec['case_id']] += 1
            C['last22_content'][spec['case_id'] + ' ' + ' | '.join(f"{keyrole[e['event_id']]} {e['method']} {npath(e['path'])} {e['bytes']}" for e in w)] += 1
            C['last22_stage'][spec['case_id'] + ' ' + d['true_stage_at_cutoff']] += 1
        C['last_case_n'][spec['case_id']] += 1
        if spec['case_id'] == 'C7_discovery_unused':
            pre = [r for r in au['agent_requests'] if r['started_s'] < cut]
            C['C7_agent_requests_before_cut'][' | '.join(f"{r['slot']} {r['method']} {r['path']}" for r in pre)] += 1

out = {k: dict(sorted(v.items(), key=str)) for k, v in C.items()}
Path(sys.argv[2]).write_text(json.dumps(out, indent=1, ensure_ascii=False))
print(json.dumps(out, indent=1, ensure_ascii=False))
