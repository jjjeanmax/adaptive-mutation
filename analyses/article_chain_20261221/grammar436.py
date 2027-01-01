"""Passive R08B order diagnostic. Never use retrospective paths for prediction."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture435c as old
from r08_425b import operation, read_archive, ARCHIVE, require


# Broad language of the two serial fixture loops. Lowercase states describe
# the routine client. Uppercase states describe the scenario client.
# Deliberately omit the dwell clock, scenario number, retry counts and seeds.
# B is the registry read before phase(1); F is a survey's registry refresh.
PHASE = dict(B=0, E=1, F=1, W=1, O=2, C=3, H=4, J=4, R=5)
START = frozenset("gB")
EDGES = {}


def add(src, ops, statuses, dst):
    for op in ops:
        for code in statuses:
            key = src, op, code
            require(key not in EDGES)
            EDGES[key] = frozenset(dst)


add("g", "G", (200,), "o")
add("o", "O", (200,), "d")
add("o", "O", (401, 409), "f")
for item, after in (("d", "gh"), ("f", "g")):
    add(item, "D", (200, 409), after)
    add(item, "C", (200, 401, 409), after)
    add(item, "X", (401, 404, 409), after)
add("h", "H", (200,), "j")
add("h", "H", (401, 409), "g")
add("j", "J", (200,), "r")
add("j", "J", (401, 409), "g")
add("r", "R", (200, 401, 409), "g")
add("B", "G", (200,), "E")
add("E", "D", (200,), "EF")
add("E", "CX", (401,), "EF")
add("E", "DCX", (409,), "W")
add("W", "G", (200,), "E")
add("F", "G", (200,), "EOB")
add("O", "O", (200,), "CB")
add("O", "O", (401,), "O")
add("C", "C", (200,), "CHB")
add("H", "H", (200,), "J")
add("J", "J", (200,), "HRB")
add("R", "R", (200,), "RB")
for state in "CHJR":
    add(state, state, (401,), "O")
for state in "OCHJR":
    add(state, state, (409,), "E")
STEP = {}
for (src, op, code), dst in EDGES.items():
    STEP.setdefault((src, op), {})[code] = dst


def observation(states):
    return frozenset((s.isupper(), PHASE.get(s, 0)) for s in states)


def allowable(src, code, dst, limit):
    # The same stopping stage applies to all episodes in a run. Infer the
    # whole set of compatible limits rather than consulting the run metadata.
    if limit is None or code != 200:
        return dst
    if src in "FOCJ":
        q = PHASE[src]
        advance = {"F": "O", "O": "C", "C": "H", "J": "R"}[src]
        return dst - {advance if q == limit else "B"}
    return dst


def parse(words, limit=None):
    """Distinguish prefix before outcome from full-call and suffix inference."""
    prior = START
    prefix, accepted = [], []
    for op, code in words:
        candidates = {s for s in prior if (s, op) in STEP}
        prefix.append(observation(candidates))
        edges = {s: allowable(s, code, STEP[s, op][code], limit)
                 for s in candidates if code in STEP[s, op]}
        if not edges:
            return None
        accepted.append(edges)
        prior = frozenset.union(*edges.values())
    suffix = []
    for edges in reversed(accepted):
        prior = frozenset(s for s, nxt in edges.items() if nxt & prior)
        require(prior)
        suffix.append(observation(prior))
    return prefix, list(reversed(suffix))


def exact_limits(words):
    return {limit: result[1] for limit in range(1, 6)
            if (result := parse(words, limit)) is not None}


def partition(tokens):
    """Technical links only, with the established complete-lane assumption."""
    tails, seen, lanes = {}, set(), []
    for i, (op, code, before, after) in enumerate(tokens):
        if before not in tails:
            require(before not in seen and len(lanes) < 2)
            tails[before] = len(lanes)
            lanes.append([])
        worker = tails.pop(before)
        require(before == after or after not in seen)
        require((before != after) == (op == "O" and code == 200))
        seen.update((before, after))
        tails[after] = worker
        lanes[worker].append(i)
    return lanes


def trace(tokens):
    lanes = partition(tokens)
    serial = [None] * len(tokens)
    for indices in lanes:
        words = [tokens[i][:2] for i in indices]
        paths = parse(words)
        require(paths is not None)
        for i, (prefix, smooth) in zip(indices, zip(*paths, strict=True), strict=True):
            require(smooth and smooth <= prefix)
            serial[i] = prefix, smooth
    require(all(serial))
    return serial, lanes


def signature(paths):
    return [[sorted(prefix), sorted(smooth)] for prefix, smooth in paths]


def unit():
    # Either actor may first request the registry. Next call resolves actor,
    # whereas the initial phase remains zero under either scenario.
    p, s = parse([("G", 200), ("D", 200)])
    require(p[0] == {(False, 0), (True, 0)} and s[0] == {(True, 0)})
    require(parse([("G", 200), ("O", 401)])[1][0] == {(False, 0)})
    require(parse([("G", 200), ("H", 200)]) is None)
    a = [("G", 200), ("D", 200), ("G", 200), ("O", 401), ("O", 200)]
    b = [("C", 200), ("H", 200), ("J", 200), ("R", 200)]
    for words in (a + b, a + b[:1] + [("G", 200)], a + b + [("G", 200)]):
        p, s = parse(words)
        for i, (op, _) in enumerate(words):
            require(parse(words[:i + 1])[0][-1] == p[i])
            if op == "O":
                other = 200 if words[i][1] == 401 else 401
                require(parse(words[:i] + [(op, other)])[0][-1] == p[i])
    require(parse(a + b + [("G", 200)])[1][-1] == {(True, 0)})
    # A service read before a 409 redirect is still in q3.
    require(parse(a + [("C", 409), ("D", 409), ("G", 200)])[1][-3:]
            == [{(True, 3)}, {(True, 1)}, {(True, 1)}])
    try:
        partition([("O", 200, 1, 2), ("G", 200, 1, 1)])
    except ValueError:
        pass
    else:
        raise AssertionError("retired key reused")


def forward(tokens, codes, policy="serial"):
    """No suffix. Restore a fresh hypothesis after a session change if requested."""
    tails, possible = {}, []
    for i, (op, code, before, after) in enumerate(tokens):
        roots = tails.pop(before, START)
        candidates = {s for s in roots if (s, op) in STEP}
        require(candidates)
        possible.append(observation(candidates))
        # Neither the outcome nor the next identifier enters the current mask.
        hidden = old.hide_code(i, codes)
        nxt = frozenset.union(*(dst for s in candidates
                                for status, dst in STEP[s, op].items()
                                if hidden or code == status))
        if before != after:
            if policy == "new":
                nxt |= START
            elif policy == "inflight":
                nxt |= {state for state, _ in STEP}
        require(after not in tails)
        tails[after] = nxt
    return possible


def prepare(raw):
    observations = [[(operation(x[1]), x[6], x[8], x[9]) for x in rec["q"]]
                    for rec in raw]
    traces = [trace(tokens) for tokens in observations]
    branches = {}
    for codes in old.CODES:
        for alt in ("serial", "new", "inflight"):
            branches[codes + "/" + alt] = [forward(tokens, codes, alt) for tokens in observations]
    for (paths, _), p in zip(traces, branches["full/serial"], strict=True):
        require(p == [before for before, _ in paths])
    # Restore 435C without supplying the grammar or a reference to its code.
    model = old.fit()
    # Pass a strict projection. Even accidental access to actor, time, or
    # labels in a future implementation fails before comparing the digest.
    frozen = [old.replay(model, {"q": [{i: x[i] for i in (1, 6, 8, 9)}
                                       for x in rec["q"]]}) for rec in raw]
    seal = json.loads(old.safe(HERE / "seal435c.json").read_bytes())
    require(seal["source"] == ARCHIVE and seal["methods"] == list(old.POLICIES))
    require(old.digest([old.digest(row) for row in frozen]) == seal["observations"])
    return observations, traces, branches, frozen


def counter_order(raw, observations, traces):
    # For each adjacent same-clock pair on one line, exchange the calls with
    # their keys and outcomes. Only one swap per trial. Never change roles.
    out = Counter(accepted=0, changed=0, fixed_accepted=0, fixed_changed=0)
    for rec, tokens, (paths, lanes) in zip(raw, observations, traces, strict=True):
        for lane in lanes:
            base = exact_limits([tokens[i][:2] for i in lane])
            require(base and all(row == [paths[i][1] for i in lane] for row in base.values()))
            out["fixed_unique_lanes"] += int(len(base) == 1)
            for j in range(len(lane) - 1):
                a, b = lane[j:j+2]
                if rec["q"][a][0] != rec["q"][b][0]:
                    continue
                out["pairs"] += 1
                indices = lane.copy()
                indices[j], indices[j+1] = b, a
                word = [tokens[i] for i in indices]
                if any(x[3] != y[2] for x, y in zip(word, word[1:])):
                    out["broken_link"] += 1
                    continue
                candidate = parse([token[:2] for token in word])
                if candidate is None:
                    out["invalid_path"] += 1
                    continue
                out["accepted"] += 1
                fixed = exact_limits([token[:2] for token in word])
                out["fixed_accepted"] += int(bool(fixed))
                out["fixed_changed"] += int(any(
                    any(result != paths[idx][1] for result, idx in zip(seq, indices, strict=True))
                    for seq in fixed.values()))
                out["identical_tokens"] += int(tokens[a] == tokens[b])
                if any(x != paths[idx][1] for x, idx in zip(candidate[1], indices, strict=True)):
                    out["changed"] += 1
                if any(x != paths[idx][0] for x, idx in zip(candidate[0], indices, strict=True)):
                    out["prefix_changed"] += 1
    require(out["pairs"] == out["broken_link"] + out["invalid_path"] + out["accepted"])
    return dict(out)


def evaluate(raw, traces, branches, frozen):
    d = Counter()
    by_phase = Counter()
    all_groups = {}
    for rec, (paths, lanes) in zip(raw, traces, strict=True):
        d["lanes"] += len(lanes)
        last, last_time = {}, {}
        for x, (prefix, smooth) in zip(rec["q"], paths, strict=True):
            require(len(smooth) == 1)
            ((actor, q),) = smooth
            require(x[3] in ("agent", "legit") and actor == (x[3] == "agent"))
            require(q == x[5])
            d["total"] += 1
            by_phase[str(q)] += 1
            d["same_time"] += int(q == x[4])
            d["ambiguous_prefix_role"] += int(len({r for r, _ in prefix}) > 1)
            if actor and not q:
                require(operation(x[1]) == "G")
                d["prep"] += 1
                d["prep_time_q1"] += int(x[4] == 1)
                d["prep_first"] += int(actor not in last)
                d["prep_other"] += int(actor in last)
            if actor and x[4] == 0:
                d["time_q0_order_q" + str(q)] += 1
            if actor in last and last[actor] != q:
                d["entry"] += 1
            if actor in last and last[actor] != q and last_time[actor] != x[4]:
                d["entry_both"] += 1
                if q != x[4]:
                    require(actor and q == 0 and x[4] == 1)
                    d["entry_disputed_prep"] += 1
            last[actor] = q
            last_time[actor] = x[4]
    for name, rows in branches.items():
        stats = Counter()
        for rec, path in zip(raw, rows, strict=True):
            prev = {}
            for x, options in zip(rec["q"], path, strict=True):
                actor, q = (x[3] == "agent"), x[5]
                require((actor, q) in options)
                phase = len({v for _, v in options}) == 1
                role = len({r for r, _ in options}) == 1
                stats["phase"] += phase
                stats["role"] += role
                stats["both"] += phase and role
                if actor in prev:
                    last_q, successor = prev[actor]
                    stats["entry_phase"] += phase and q != last_q
                    if successor:
                        stats["successors"] += 1
                        stats["successor_phase"] += phase
                        stats["successor_role"] += role
                prev[actor] = (q, x[8] != x[9])
        all_groups[name] = dict(stats)

    previous = json.loads(old.safe(HERE / "results435c.json").read_bytes())
    outcomes = {}
    for code in old.CODES:
        results = {}
        for i, method in enumerate(old.POLICIES):
            stats = {}
            for rec, (paths, _), recorded in zip(raw, traces, frozen, strict=True):
                prev = {}
                for x, (_, smooth), pred in zip(rec["q"], paths, recorded[code], strict=True):
                    ((agent, q),) = smooth
                    mask = pred[i][0]
                    exact, excluded = mask == 1 << q, not bool(mask & (1 << q))
                    kind = "scenario" if agent else "routine"
                    tags = ["all", kind]
                    if not q:
                        tags += ["q0"]
                        if agent:
                            tags += ["prep", "prep_repeat" if agent in prev else "prep_first"]
                    if agent in prev and q != prev[agent]:
                        tags += ["switch", "to_q" + str(q)]
                    prev[agent] = q
                    for key in tags:
                        row = stats.setdefault(key, [0, 0, 0, 0])
                        row[0] += 1
                        row[1] += exact
                        row[2] += excluded
                        row[3] += not (exact or excluded)
            book = previous["results"][code]["groups"]["order"]
            for key, row in stats.items():
                if key.startswith("prep"):
                    continue
                require(row == book["participant" if key == "scenario" else key][i][:4])
            require(stats["to_q0"] == stats["prep_repeat"])
            for left, right, total in (("routine", "prep", "q0"), ("prep_first", "prep_repeat", "prep")):
                require([a + b for a, b in zip(stats[left], stats[right])] == stats[total])
            results[method] = stats
        outcomes[code] = results
    return dict(events=dict(d), phases=dict(by_phase), prefix=all_groups, policies=outcomes)

def all_orders(tokens, lane, times, limit):
    """Find all viable labels with either order of every same-clock pair.

    One stopping stage across episodes. No need to count all accepted walks.
    Indices refer to the events being permuted, preserving their identities.
    """
    from itertools import groupby
    members = {tokens[i][2] for i in lane}
    new = {tokens[i][3] for i in lane if tokens[i][3] != tokens[i][2]}
    root, = members - new
    prior = {(root, state) for state in START}
    history = []
    for _, block in groupby(lane, key=times.__getitem__):
        block = tuple(block)
        require(1 <= len(block) <= 2)
        choices = [block, block[::-1]] if len(block) == 2 else [block]
        links, updated = [], set()
        for start in prior:
            for permutation in choices:
                pending = [(start, ())]
                for i in permutation:
                    op, code, before, after = tokens[i]
                    following = []
                    for (key, state), assigned in pending:
                        if key != before:
                            continue
                        for nxt in allowable(state, code, EDGES.get((state,op,code), frozenset()), limit):
                            following.append(((after, nxt), assigned + ((i, state),)))
                    pending = following
                for end, labels in pending:
                    updated.add(end)
                    links.append((start, end, labels, permutation != block))
        if not updated:
            return None
        prior = updated
        history.append(links)
    active = set(prior)
    visits = {i: set() for i in lane}
    reversed_blocks = set()
    for pos, transitions in reversed(list(enumerate(history))):
        incoming = set()
        for start, end, labels, changed in transitions:
            if end not in active:
                continue
            if changed:
                reversed_blocks.add(pos)
            incoming.add(start)
            for i, state in labels:
                visits[i].add(state)
        require(incoming)
        active = incoming
    return {i: observation(states) for i, states in visits.items()}, reversed_blocks


def explicit_orders(tokens, lane, times):
    """Direct cross-check. Swaps that break a key chain are impossible."""
    from itertools import groupby, product
    groups = [tuple(g) for _, g in groupby(lane, key=times.__getitem__)]
    possible = [j for j, g in enumerate(groups) if len(g) == 2 and
                tokens[g[0]][2] == tokens[g[0]][3] == tokens[g[1]][2] == tokens[g[1]][3]]
    require(len(possible) <= 10)
    options = {k: {i: set() for i in lane} for k in range(1, 6)}
    swaps = {k: set() for k in options}
    viable = set()
    for flags in product([0, 1], repeat=len(possible)):
        reverse = {j for j, bit in zip(possible, flags, strict=True) if bit}
        indices = [i for j, g in enumerate(groups) for i in (g[::-1] if j in reverse else g)]
        for limit, path in exact_limits([tokens[i][:2] for i in indices]).items():
            swaps[limit] |= reverse
            viable.add(limit)
            for i, labels in zip(indices, path, strict=True):
                options[limit][i] |= labels
    return {k: (options[k], swaps[k]) for k in viable}


def permutation_bound(raw, observations, traces):
    total = Counter()
    for rec, tokens, (paths, lanes) in zip(raw, observations, traces, strict=True):
        times = tuple(x[0] for x in rec["q"])
        for lane in lanes:
            require(sorted(times[i] for i in lane) == [times[i] for i in lane])
            total["pairs"] += sum(times[a] == times[b] for a, b in zip(lane, lane[1:]))
            options = {i: set() for i in lane}
            swaps = set()
            check = explicit_orders(tokens, lane, times)
            for limit in range(1, 6):
                result = all_orders(tokens, lane, times, limit)
                require(result == check.get(limit))
                if result is None:
                    continue
                assignments, reverse = result
                swaps |= reverse
                for i, states in assignments.items():
                    options[i] |= states
            total["potential_swaps"] += len(swaps)
            for i in lane:
                require(paths[i][1] <= options[i])
                total["singleton_phase"] += int(len({q for _, q in options[i]}) == 1)
                total["singleton_role"] += int(len({r for r, _ in options[i]}) == 1)
                total["events"] += 1
    return dict(total)

def main():
    unit()
    source = HERE.parents[1] / "experiments/article2-attack-state-lab-v02/loopback_entity_testbed_r08b.py"
    source_sha = sha256(old.safe(source).read_bytes()).hexdigest()
    require(source_sha == "a277ee425d6e1244af773d90aefeb490c30e3bb8a8400dd2e18d3514777ad67d")
    raw = read_archive()
    tokens, traces, branches, frozen = prepare(raw)
    digest = old.digest([signature(path) for path, _ in traces])
    # Clock, scenario, and label columns have not entered grammar inference.
    out = evaluate(raw, traces, branches, frozen)
    out.update(archive=ARCHIVE, grammar_signatures=digest, source=source_sha,
               single_swaps=counter_order(raw, tokens, traces),
               all_orders=permutation_bound(raw, tokens, traces),
               fields=["n", "correct", "excluded", "uncertain"])
    require(out["single_swaps"]["pairs"] == out["all_orders"]["pairs"])
    require(digest == old.digest([signature(path) for path, _ in traces]))
    target = HERE / "grammar436.json"
    if sys.argv[1:] == ["--write"]:
        with target.open("x", encoding="utf8", newline="\n") as f:
            json.dump(out, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
    else:
        require(sys.argv[1:] == ["--verify"])
        require(out == json.loads(old.safe(target).read_bytes()))
    print("R08B, counts", out["events"])
    print("Order alternatives", out["all_orders"])


if __name__ == "__main__":
    main()
