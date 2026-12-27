"""Audit the sealed 225 log without importing the receiver or scheduler."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import zlib

HERE = Path(__file__).resolve().parent
KINDS = ("report", "index", "values", "index", "values")
PHASES = (0, 3, 5, 0, 0)
PAIRS = {"report": ("01", "23"), "index": ("02", "13"), "values": ("03", "12")}


def load():
    raw = b"".join((HERE / "records225.zb64").read_bytes().split())
    return json.loads(zlib.decompress(b64decode(raw, validate=True)))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(record, key, role, variant, order, final):
    require(len(record) == 11 + 3 * final, "incomplete record")
    start, wanted, echo, observed, admit, a, b, at, received, names, mask = record[:11]
    expected = list(map(int, PAIRS[KINDS[role]][variant]))
    if order:
        expected.reverse()
    require(key == echo and observed == wanted == expected, "different request")
    require(0 < start <= admit <= a <= b <= at <= received, "time order")
    require(type(mask) is int and 0 < mask < 64 and type(names) is list, "no response")
    if final:
        use, done, actual = record[11:]
        require(received <= use <= done, "use order")
        # Independent check of which rows contributed to each bin. No phase
        # or classifier input is used to calculate the actual memberships.
        bins = defaultdict(list)
        for row in range(16):
            bits = format(row, "04b")
            bins[tuple(bits[i] for i in expected)].append(row)
        require(len(actual) == 4 and all(type(x) is int and 0 <= x < 65536 for x in actual),
                "bad membership")
        got = [[i for i in range(16) if x & (1 << i)] for x in actual]
        require(sorted(got) == sorted(bins.values()), "different result")


def ceiling(examples):
    groups = defaultdict(Counter)
    for features, label in examples:
        groups[features][label] += 1
    return sum(max(counts.values()) for counts in groups.values())


def minimum_separated(q0, q3, q5, pure):
    """Necessary condition on paired examples for 80% correct, <=5% excluded.

    If a pair cannot be separated, only one of its members can ever get
    a correct singleton, and the other must count as an exclusion.
    """
    require(q0 == q3 + q5 + pure, "unpaired denominators")
    needed = [(4 * x + 4) // 5 for x in (q0, q3, q5)]
    return max(0, needed[1] + needed[2] - q0 // 20,
               needed[0] - pure - q3 // 20 - q5 // 20,
               sum(needed) - q0)


def score(data):
    require(data["clock"] == "perf_counter_ns", "clock")
    seen, pairs, elapsed, margin = set(), defaultdict(dict), [], []
    results = [Counter() for _ in KINDS]
    by_phase = defaultdict(Counter)
    masks = Counter()
    changes = Counter()
    for session, t, key, v, order, old, role, first, final in data["rows"]:
        require(t in (0, 1) and t not in pairs[session] and key not in seen, "duplicate")
        require(v in (0, 1) and order in (0, 1) and old in range(5) and role in range(5),
                "invalid design")
        verify(first, key, old, v, order, False)
        verify(final, key, role, v, order, True)
        seen.add(key)
        pairs[session][t] = (v, order, old, role, first, final)
        require(data["zero"] <= first[0] and first[8] < final[0], "revision order")
        latency = final[8] - final[0]
        elapsed.append(latency)
        margin.append(final[11] - final[8])
        timely = latency <= 250_000_000 and final[8] < final[11]
        label = 1 << PHASES[role]
        mask = final[10]
        masks[mask] += 1
        counts = dict(n=1, on_time=timely, stale_match=first[9] == [KINDS[role]],
                      stale_exclusion=not (first[10] & label),
                      matched=final[9] == [KINDS[role]], singleton=mask == label,
                      timely_singleton=timely and mask == label,
                      excluded=not (mask & label), ambiguous=mask.bit_count() > 1,
                      total_size=mask.bit_count())
        results[role].update(counts)
        by_phase[PHASES[role]].update(counts)
        phase_change = PHASES[old] != PHASES[role]
        changed = KINDS[old] != KINDS[role]
        changes.update(dict(role=old != role, grouping=changed, phase=phase_change,
                            same_group_new_phase=not changed and phase_change,
                            same_phase_new_group=changed and not phase_change))
    design, twin = Counter(), defaultdict(dict)
    history, first_only, second_only, joint, read = [], [], [], [], []
    overlapping = 0
    for p in pairs.values():
        require(set(p) == {0, 1}, "missing task")
        v, order = p[0][:2]
        require((v, order) == p[1][:2] and
                max(z[4][8] for z in p.values()) < min(z[5][0] for z in p.values()),
                "pair order")
        overlapping += max(z[5][4] for z in p.values()) < min(z[5][12] for z in p.values())
        design[(v, order, *p[0][2:4], *p[1][2:4])] += 1
        for t, (_, _, old, role, first, final) in sorted(p.items()):
            current = tuple(final[3])
            # Include both prior work plans, the other receiver's current
            # fields and the lane. Exclude arbitrary IDs, clocks and role codes.
            context = (t, *(tuple(z[i][3]) for z in (p[0], p[1]) for i in (4, 5)))
            history.append((context, PHASES[role]))
            first_only.append((current[0], KINDS[role]))
            second_only.append((current[1], KINDS[role]))
            joint.append((current, KINDS[role]))
            read.append(("GET", KINDS[role]))
            if role:
                twin[(v, order, old, t, *p[1-t][2:4], KINDS[role])][role] = (
                    context, first[10], final[10], final[9], final[13])
    require(design == Counter(product(range(2), range(2), *[range(5)] * 4)), "coverage")
    require(len(twin) == 2000 and all(set(x) in ({1, 3}, {2, 4}) for x in twin.values()),
            "twin coverage")
    same = sum(a == b for a, b in (x.values() for x in twin.values()))
    elapsed.sort()
    cap = {i: x["n"] // 20 for i, x in by_phase.items()}
    lower = minimum_separated(*(by_phase[i]["n"] for i in (0, 3, 5)), results[0]["n"])
    return dict(minimum_pairs_to_separate=lower, roles=results, phases=by_phase, masks=masks, changes=changes,
                paired_sessions=len(pairs), overlap_at_receiver=overlapping,
                twins=len(twin), same_observed_and_output=same,
                grouping_bounds=dict(read=ceiling(read), left=ceiling(first_only),
                                     right=ceiling(second_only), joint=ceiling(joint)),
                forced_phase_ceiling=ceiling(history),
                q3_q5_cap_at_q0_limit=cap[0],
                q0_cap_at_q3_q5_limits=results[0]["n"] + cap[3] + cap[5],
                latency_ns=dict(min=elapsed[0], middle_two=elapsed[2499:2501],
                                p95_nearest_rank=elapsed[4749], max=elapsed[-1]),
                min_margin_ns=min(margin))


if __name__ == "__main__":
    print(json.dumps(score(load()), indent=2, sort_keys=True))
