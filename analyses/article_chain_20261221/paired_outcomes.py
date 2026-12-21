"""Descriptive bounds from already verified outcomes. No actions, joins by time or imputation.

The caller supplies the pre-enrolled matched design and the trusted output of
article5 terminal_outcomes.EvidenceVerifier.audit(), plus independently audited
service outcomes. This reducer does not authenticate any of these inputs.
"""
from collections import Counter


def require(value):
    if not value:
        raise ValueError("unpaired or invalid evidence")


def bit(value):
    require(value is None or (type(value) is int and value in (0, 1)))
    return value


def joint(y, s):
    """Y=1 means the agent reached its goal. S=1 means service limits were met."""
    y, s = bit(y), bit(s)
    if y == 1 or s == 0:
        return 0
    return 1 if y == 0 and s == 1 else None


def bounds(values):
    c = Counter(values)
    return dict(n=len(values), yes=c[1], no=c[0], unknown=c[None],
                possible_yes=[c[1], c[1] + c[None]])


def paired(left, right):
    """Sharp count bounds for the difference, conditional on the assigned blocks."""
    require(left and left.keys() == right.keys())
    wins = losses = ties = unknown = lo = hi = 0
    for k, a in left.items():
        b = right[k]
        lo += int(a == 1) - int(b != 0)
        hi += int(a != 0) - int(b == 1)
        if a is None or b is None:
            unknown += 1
        elif a == b:
            ties += 1
        elif a > b:
            wins += 1
        else:
            losses += 1
    return dict(pairs=len(left), wins=wins, losses=losses, ties=ties,
                unresolved=unknown, net_count_bounds=[lo, hi])


def summarize(design, report, service, *, reference):
    """Each incident block must have one assignment per policy, including failed chains.

    design carries study_id, plan_sha256 and the preregistered assignments with
    extra block_id and service_protocol_id. The service evidence uses the same
    identity plus S. An absent service row yields unknown, never an assumed pass.
    """
    require(report["schema"] == "article5.terminal-evidence-report/1"
            and report["study_id"] == design["study_id"]
            and report["plan_sha256"] == design["plan_sha256"]
            and report["evidence_origin"] in ("recorded_observation", "test_fixture")
            and not report["unplanned_records"])
    keys = ("study_id", "run_id", "assignment_id", "physical_episode_id", "episode_id",
            "session_id", "target_id", "context_id", "goal_id", "stage", "policy_id")
    assigned, blocks, strata, runs, sessions, physical = {}, {}, {}, set(), set(), set()
    for a in design["assignments"]:
        require(all(type(a[k]) is str and a[k].strip()
                    for k in (*keys, "block_id", "service_protocol_id")))
        aid, block, policy = a["assignment_id"], a["block_id"], a["policy_id"]
        run = (a["run_id"], a["episode_id"])
        require(aid not in assigned and a["study_id"] == design["study_id"]
                and run not in runs and a["session_id"] not in sessions
                and a["physical_episode_id"] not in physical)
        runs.add(run)
        sessions.add(a["session_id"])
        physical.add(a["physical_episode_id"])
        t0, t1 = (a["horizon"][k] for k in ("start_ns", "end_ns"))
        require(type(t0) is int and type(t1) is int and 0 <= t0 < t1)
        stratum = (a["goal_id"], a["stage"], a["context_id"], a["service_protocol_id"], t1-t0)
        require(strata.setdefault(block, stratum) == stratum)
        arms = blocks.setdefault(block, {})
        require(policy not in arms)
        arms[policy] = aid
        assigned[aid] = a
    policies = sorted({a["policy_id"] for a in assigned.values()})
    require(len(policies) > 1 and reference in policies
            and all(set(b) == set(policies) for b in blocks.values()))

    def index(rows, for_service):
        result = {}
        for r in rows:
            aid = r["assignment_id"]
            require(aid in assigned and aid not in result)
            a = assigned[aid]
            require(all(a[k] == r[k] for k in keys)
                    and all(type(r["horizon"][k]) is int for k in ("start_ns", "end_ns"))
                    and r["horizon"] == a["horizon"])
            if for_service:
                require(r["service_protocol_id"] == a["service_protocol_id"]
                        and r["plan_sha256"] == design["plan_sha256"])
                result[aid] = bit(r["S"])
            else:
                require(r["retained_in_assigned_denominator"] is True)
                item = r["terminal_outcome"]
                y = bit(item["Y"])
                if y is not None:
                    require(item["status"] == ("goal_not_observed_in_complete_horizon",
                                               "goal_achieved_confirmed")[y])
                result[aid] = y
        return result

    terminal, served = index(report["rows"], False), index(service, True)
    require(terminal.keys() == assigned.keys())
    arms, summaries = {}, {}
    for p in policies:
        ids = {k: b[p] for k, b in blocks.items()}
        arms[p] = {k: joint(terminal[i], served.get(i)) for k, i in ids.items()}
        summaries[p] = dict(Y=bounds([terminal[i] for i in ids.values()]),
                            S=bounds([served.get(i) for i in ids.values()]),
                            J=bounds(list(arms[p].values())))
    declared = sum(r["terminal_outcome"].get("independent_organization_declared") is True
                   for r in report["rows"])
    return dict(origin=report["evidence_origin"], plan_sha256=design["plan_sha256"],
                separate_organization_declared_rows=declared, external_independence_verified=False,
                empirical_claim_certified=False, reference=reference, by_policy=summaries,
                J_minus_reference={p: paired(v, arms[reference]) for p, v in arms.items() if p != reference})
