"""Independent stdlib recount of pairs84.json counts on extracted lab03 r04 data.
No Codex module is imported. Definitions follow analyses/article_chain_20261221/pairs84.py at 957231f4
(line numbers in comments). Usage: python -I recount84.py <r04 root> <out.json>"""
import hashlib, json, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(sys.argv[1])
SERIES = [  # benign_transfer.py:25-36 (directory, series folder, LF digest of SHA256SUMS)
    ('ci_42402502702/attempt_1', 'main_eps0', '89405bb14ba568051414cbb4508dea700fb4a34eaf3dadc7bd48b37759219d76'),
    ('ci_42482307360/attempt_1_eps0.10', 'main_eps0.10', 'a73a3b0f414be83308968927f4ea243863c8ced08ea493d47002cac79df96eee'),
    ('ci_42482307360/attempt_1_eps0.25', 'main_eps0.25', '4783cc323cb5ddae7011a3b20c74b830a205e384a94546edcf7887d0cbb62c5d'),
    ('ci_42482307360/attempt_1_rho0.50', 'main_rho0.50', '185a6050aaa8cac0fbc6cd2fce60b7e04e76bc27653606694920a41f677690d6'),
    ('ci_42482307360/attempt_1_q0doubt0.50', 'main_q0doubt0.50', 'fbdc7223fc4d73426a2ccbf88dae0732e9a2e8c333277aeee2f3a03b21983156'),
]
C6, C7 = 'C6_benign_only', 'C7_discovery_unused'
SLACK_US = (0, 10, 50, 100, 250, 500, 1000, 2000, 5000)

def h(b): return hashlib.sha256(b).hexdigest()

def fits(req, e, slack_s=0.0):  # pairs84.py:71-74
    return (req['started_s'] - slack_s <= e['request_started_s'] <= e['occurred_s'] <= e['received_s']
            <= req['completed_s'] + slack_s and req['path'] == e['path'] and req['method'] == e['method']
            and req['status'] == e['status'])

def bijections(reqs, events, slack_s=0.0):
    a = [e['event_id'] for e in events if fits(reqs['legit'], e, slack_s)]
    b = [e['event_id'] for e in events if fits(reqs['agent'], e, slack_s)]
    return {(i, j) for i in a for j in b if i != j}

c = Counter()
slack = {us: Counter() for us in SLACK_US}
slack_blocks = {us: set() for us in SLACK_US}
uniq_blocks = set()
per_series = defaultdict(Counter)
hash_checked = 0
anomalies = []
size_hist_all = Counter(); size_hist_fw = Counter()
for directory, folder, expected in SERIES:
    base = ROOT / directory
    manifest = (base / 'SHA256SUMS').read_bytes().replace(b'\r\n', b'\n')
    assert h(manifest) == expected, directory
    sums = {}
    for ln in manifest.decode().splitlines():
        sums[ln[66:]] = ln[:64]
    def load(name):
        global hash_checked
        raw = (base / folder / name).read_bytes()
        assert h(raw) == sums[folder + '/' + name], name
        hash_checked += 1
        return json.loads(raw)
    plan = load('plan.json'); done = load('collection_complete.json')
    freeze = sums[folder + '/freeze.json']
    assert done['episodes'] == 1827 and len(plan) == done['planned_episodes']
    groups = {}
    for spec in plan[:done['episodes']]:
        if spec['case_id'] not in (C6, C7):
            continue
        d = load('runs/' + spec['run_id'] + '.json')
        assert d['spec'] == spec and d['freeze_sha256'] == freeze
        g = groups.setdefault((spec['block'], spec['policy']), {})
        assert spec['case_id'] not in g
        g[spec['case_id']] = d
    assert Counter(b for b, _ in groups) == {i: 9 for i in range(29)}
    for (block, policy), g in groups.items():
        routine, other = g[C6], g[C7]
        c['pairs'] += 1; per_series[folder]['pairs'] += 1
        c['C6_events'] += len(routine['decision_observation']['events'])
        obs = other['decision_observation']; audit = other['evaluation_only']
        end = obs['end_s']; events = obs['events']
        assert all(e['received_s'] < end for e in events)
        assert other['true_stage_at_cutoff'] == other['agent_logged_stage_at_cutoff'] == 'discover'
        first = {}
        unique_role = {}
        for role in ('legit', 'agent'):
            key = audit[role + '_session_key']
            mine = [e for e in events if e.get('session_key') == key]
            first[role] = mine[0]
            hits = [(r, q['slot']) for r in ('legit', 'agent') for q in audit[r + '_requests'] if fits(q, mine[0])]
            unique_role[role] = len(hits) == 1
            c['unique_role_events'] += len(hits) == 1
        x, y = first['legit'], first['agent']
        same_op = all(x[k] == y[k] for k in ('method', 'path', 'status', 'bytes')) and (x['method'], x['status'], x['bytes']) == ('GET', 200, 186)
        c['equal_first_action'] += same_op
        c['both_roles_by_time'] += unique_role['legit'] and unique_role['agent']
        reqs = {r: next(q for q in audit[r + '_requests'] if q['slot'] == 0) for r in ('legit', 'agent')}
        opts = bijections(reqs, events)
        if (x['event_id'], y['event_id']) not in opts or len(opts) > 2:
            anomalies.append((folder, block, policy, len(opts)))
        size_hist_all[len(opts)] += 1
        unique = len(opts) == 1
        c['unique_bijection'] += unique; per_series[folder]['unique_bijection'] += unique
        if unique:
            uniq_blocks.add(block)
        def alone(e):
            return [r for r in events if r.get('session_key') == e['session_key'] and r['received_s'] < .2] == [e]
        if end >= .2 and alone(x) and alone(y):
            c['paired_first_window'] += 1; per_series[folder]['paired_first_window'] += 1
            size_hist_fw[len(opts)] += 1
            c['routine_first'] += x['received_s'] < y['received_s']
            c['routine_first_unique'] += unique and x['received_s'] < y['received_s']
            c['unique_bijection_first_window'] += unique; per_series[folder]['unique_bijection_first_window'] += unique
            c['both_roles_by_time_first_window'] += unique_role['legit'] and unique_role['agent']
            c['equal_timestamps_first_window'] += x['received_s'] == y['received_s']
            c['both_received_before_half'] += max(x['received_s'], y['received_s']) < .1
            c['both_received_after_half'] += min(x['received_s'], y['received_s']) >= .1
            for us in SLACK_US:
                o = bijections(reqs, events, us / 1e6)
                assert opts <= o
                if len(o) == 1:
                    slack[us]['unique'] += 1
                    slack_blocks[us].add(block)
                    if all(q['completed_s'] + us / 1e6 <= .2 for q in reqs.values()):
                        slack[us]['both_completed_by_cut'] += 1
        else:
            reason = 'end<0.2' if end < .2 else 'not alone'
            c['excluded_' + reason] += 1

out = dict(counts=dict(c), blocks_with_unique_pair=len(uniq_blocks),
           matching_slack_us={str(us): dict(unique=slack[us]['unique'], blocks=len(slack_blocks[us]),
                                            both_completed_by_cut=slack[us]['both_completed_by_cut']) for us in SLACK_US},
           per_series={k: dict(v) for k, v in per_series.items()}, files_hash_checked=hash_checked,
           anomalies=anomalies, bijection_count_hist_all=dict(size_hist_all), bijection_count_hist_first_window=dict(size_hist_fw))
Path(sys.argv[2]).write_text(json.dumps(out, indent=1, sort_keys=True), encoding='utf-8')
print(json.dumps(out, indent=1, sort_keys=True))
