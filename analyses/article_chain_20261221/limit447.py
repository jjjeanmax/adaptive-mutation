"""Information limit of first-call evidence, retrospective diagnosis only.

No test-fitted mapping is returned, kept or used for predictions. Compute
a ceiling on the number of successes an oracle could ever guarantee when
identical first-call keys must receive identical phase sets.
"""
from pathlib import Path
from collections import Counter, defaultdict
from bisect import bisect_right
import sys
import json

from scipy.optimize import linprog
from scipy.sparse import coo_matrix

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from capture445 import c, load, require, sequence, training, Stream, notice
from capture446c import prepare
from score445 import permutations


def capture(row, params, admit):
    # First-call key is fixed before any future command. No role, order
    # identity, status, wall-clock, current notice, scenario or phase.
    stream = Stream(*params)
    keys, second = {}, {}
    pending = 0
    for _, i, e in sequence(row):
        if i is None:
            stream.returned(c.ref.ACTORS.index(e["actor"]))
            pending -= 1
            continue
        op = c.operation(e)
        if pending == 0:
            states = frozenset(stream.cursor.stream.states)
            require(all(x is None and y is None for _, _, x, y in states))
            keys[i] = tuple((op, frozenset((s[lane], s[1-lane]) for s in states))
                            for lane in (0, 1))
            previous, a = states, op
        else:
            require(pending == 1 and previous is not None)
            second[i] = admit(previous).paired(a, op)[1]
            previous = None
        stream.issue(op)
        stream.observe(notice(row, e))
        pending += 1
    stream.check_end()
    return keys, second


def collect():
    """Only post-freeze diagnostics. First appearances by true interval."""
    params, _ = training()
    admit, _ = prepare(params)
    sizes, counts = Counter(), Counter()
    pairs, starts = [], []
    pops = defaultdict(Counter)
    old = load("results446c.json")
    for src, _, row, _ in c.inputs(False):
        keys, second = capture(row, params, admit)
        log = c.ref.direct(row)
        links = c.ref.compatibility(log, row["clients"])
        edges, _ = permutations(row,sequence(row))
        end = row["observation_end_s"]
        stamps = [s["time_s"] for s in row["truth"]]
        for k, s in enumerate(row["truth"][1:], 1):
            if s["time_s"] < end:
                sizes[src, s["state"]] += 1
        # All members of every disputed block have the same interval.
        # Each such block contains one call per lane in either orientation.
        # Thus a later known call cannot become first via a permutation.
        seen = set()
        events = [(t, i) for t, i, _ in sequence(row) if i is not None and t < end]
        j = 0
        while j < len(events):
            t, i = events[j]
            z = bisect_right(stamps, t)-1
            q = row["truth"][z]["state"]
            early = z > 0 and t < stamps[z]+.25
            j += 1
            require((len(edges[i]) == 2) == (links[i][0] == "ambiguous"))
            if links[i][0] == "ambiguous":
                t2, other = events[j]
                require(i in keys and other in second and links[other][0] == "ambiguous")
                require(bisect_right(stamps, t2)-1 == z and len(edges[other]) == 2)
                j += 1
                pair = (src, q, keys[i], second[other])
                pairs.append(pair)
                for lane in (0, 1):
                    pops[keys[i][lane]][q if lane else 0] += 1
                counts[src, "pairs"] += 1
                if z not in seen and early:
                    first_both = t2 < stamps[z]+.25
                    starts.append((src, q, keys[i][1], second[other][1], first_both))
                    counts[src, "paired_first"] += 1
                    counts[src, "cross_deadline"] += int(not first_both)
                seen.add(z)
            elif links[i][0] == c.ref.ACTORS[1]:
                if z not in seen and early:
                    key = keys[i][1] if i in keys else None
                    mask = second[i][1] if i in second else None
                    require((key is None) != (mask is None))
                    starts.append((src, q, key, mask, True))
                    counts[src, "known_first" if key is not None else "known_second"] += 1
                seen.add(z)
    available = Counter((s, q) for s, q, *rest in starts)
    for (s, q), n in sizes.items():
        expected = old["archive"][s]["weighted"]["first_q"+str(q)]
        require(expected["n"] == [n, n] and expected["available"] == [available[s, q]]*2)
    require(len(pairs) == 1160 and sum(counts[s, "cross_deadline"] for s in SOURCES) == 0)
    return sizes, counts, pairs, starts, pops


SOURCES = ("r04", "r05", "r06")


class Expr(Counter):
    """Integer affine expression, index -1 reserved for the constant."""
    def __add__(self, other):
        y = Expr(self)
        y.update(other)
        return y

    def neg(self):
        y = Expr()
        y.subtract(self)
        return y

    def __sub__(self, other):
        return self + other.neg()


def const(num):
    return Expr({-1: int(num)})


class Program:
    def __init__(self):
        self.n = 0
        self.constraints = []

    def var(self):
        self.n += 1
        return Expr({self.n-1: 1})

    def add(self, expr, rhs):
        require(isinstance(rhs, int))
        self.constraints.append((expr, rhs))

    def solve(self, objective, conditions):
        # Continuous relaxation. Exact rational dual verification below.
        rows = self.constraints + conditions
        ii, jj, vv, b = [], [], [], []
        for i, (expr, rhs) in enumerate(rows):
            b.append(rhs-expr[-1])
            for j, v in expr.items():
                if j >= 0 and v:
                    ii.append(i)
                    jj.append(j)
                    vv.append(v)
        mat = coo_matrix((vv, (ii, jj)), shape=(len(rows), self.n)).tocsr()
        cost = [objective[j] for j in range(self.n)]
        lp = linprog([-v for v in cost], A_ub=mat, b_ub=b, bounds=(0, 1),
                     method="highs")
        if not lp.success:
            require(lp.status == 2)
            return {"lp_infeasible": True}
        # Every nonnegative multiplier vector gives a rigorous upper
        # bound since all variables are in [0,1]. Integer rounding of
        # the primal is checked separately. No action map is exported.
        scale = 10**8
        mult = [max(0, round(-v*scale)) for v in lp.ineqlin.marginals]
        residual = [int(x)*scale for x in cost]
        for i, j, v in zip(ii, jj, vv):
            residual[j] -= mult[i]*v
        upper = (scale*objective[-1] + sum(t*u for t,u in zip(mult,b))
                 + sum(max(0, v) for v in residual))//scale
        values = [round(x) for x in lp.x]
        valid = all(sum(v*values[j] for j,v in expr.items() if j >= 0)
                    <= rhs-expr[-1] for expr, rhs in rows)
        if not valid or sum(t*u for t,u in zip(cost, values)) + objective[-1] < upper:
            # One integer optimum candidate, checked over exact integers.
            mip = linprog([-v for v in cost], A_ub=mat, b_ub=b, bounds=(0, 1),
                          integrality=1, method="highs")
            if mip.success:
                values = [round(x) for x in mip.x]
                valid = all(sum(v*values[j] for j,v in expr.items() if j >= 0)
                            <= rhs-expr[-1] for expr, rhs in rows)
        result = dict(upper=upper)
        if valid:
            lo = sum(t*u for t,u in zip(cost, values)) + objective[-1]
            require(lo <= upper and all(v in (0, 1) for v in values))
            result["witness_value"] = lo
        return result


def make_problem(data, fixed):
    sizes, counts, pairs, starts, pops = data
    program = Program()
    truth = defaultdict(set)
    for k, labels in pops.items():
        truth[k].update(labels)
    for src, q, k, _, _ in starts:
        if k is not None:
            truth[k].add(q)
    variables = {}
    for key, labels in truth.items():
        if len(labels) > 1:
            variables[key] = {q: program.var() for q in sorted(labels)}
            program.add(sum(variables[key].values(), Expr()), 1)
    def first(key, q):
        if key not in variables:
            return const(1), const(0)
        row = variables[key]
        return row[q], sum(row.values(), Expr()) - row[q]
    def second(mask, q):
        if not fixed:
            return const(1), const(0)
        return const(mask == (1 << q)), const(not mask & (1 << q))
    def minimum(a, b):
        if a == b:
            return a
        if not any(j >= 0 and x for j, x in (*a.items(), *b.items())):
            return const(min(a[-1], b[-1]))
        # Here both arguments are binary on deterministic inputs.
        v = program.var()
        program.add(v-a, 0)
        program.add(v-b, 0)
        return v
    def maximum(a, b):
        return const(1) - minimum(const(1)-a, const(1)-b)
    def smaller2(a, b):
        # Min of two scores in {0,1,2}.
        if a == b:
            return a
        if not any(j >= 0 and x for j, x in (*a.items(), *b.items())):
            return const(min(a[-1], b[-1]))
        v = program.var()+program.var()
        program.add(v-a, 0)
        program.add(v-b, 0)
        return v
    sums, n = defaultdict(Expr), Counter()
    def register(src, group, size, h, e):
        for s in ("total", src):
            sums[s, group, "h"].update(h)
            sums[s, group, "e"].update(e)
            n[s, group] += size
    for src, q, keys, masks in pairs:
        outcomes = []
        for lane, phase in enumerate((0, q)):
            h, e = first(keys[lane], phase)
            sh, se = second(masks[1-lane], 0 if lane else q)
            outcomes.append((h, e, sh, se))
        (x, y, a, b), (u, v, d, f) = outcomes
        h = smaller2(x+a, u+d)
        e = const(2)-smaller2(const(2)-y-b, const(2)-v-f)
        if keys[0] == keys[1] and q:
            # One key cannot be uniquely correct for two distinct phases.
            # If both second attempts fail, the worst orientation scores 0.
            h = minimum(h, const(int(a[-1]+d[-1] > 0)))
        register(src, "calls", 2, h, e)
        if q:
            register(src, "q0", 1, minimum(x, d), maximum(y, f))
            register(src, "q"+str(q), 1, minimum(u, a), maximum(v, b))
        else:
            register(src, "q0", 2, h, e)
        both_h = minimum(minimum(x, u), minimum(a, d))
        any_e = maximum(maximum(y, v), maximum(b, f))
        if keys[0] == keys[1] and q:
            both_h = const(0)
        register(src, "pairs", 1, both_h, any_e)
    for src, q, key, w, _ in starts:
        answers = []
        if key is not None:
            answers.append(first(key, q))
        if w is not None:
            answers.append(second(w, q))
        h, e = answers[0]
        if len(answers) == 2:
            h, e = minimum(h, answers[1][0]), maximum(e, answers[1][1])
        register(src, "first"+str(q), 0, h, e)
    for (src, q), value in sizes.items():
        for s in ("total", src):
            n[s, "first"+str(q)] += value
    return program, sums, n, len(variables)


def measure(data, fixed):
    prog, sums, n, conflicts = make_problem(data, fixed)
    def conditions(groups, *, minimum=True, safety=True, names=SOURCES):
        c = []
        for label in groups:
            for src in names:
                total = n[src, label]
                if minimum:
                    c.append((sums[src, label, "h"].neg(), -(total-total//5)))
                if safety:
                    c.append((sums[src, label, "e"], total//20))
        return c
    transitions = ["first"+str(i) for i in range(1,6)]
    phases = ["q"+str(i) for i in range(6)]
    def test(label, restrictions, src="total"):
        return prog.solve(sums[src, label, "h"], restrictions)
    base = conditions(transitions)
    safety = conditions(["calls"], minimum=False)
    all_calls = conditions(["calls"])
    safe_total = conditions(["calls"], minimum=False, names=["total"])
    report = dict(conflicts=conflicts, unconstrained=test("calls", []),
                  safety=test("calls", safety), first=test("calls", base),
                  total=test("calls", base+safe_total),
                  by_archive=test("calls", base+safety),
                  feasible=test("calls", base+all_calls),
                  both=test("pairs", base+safety),
                  both_safe=test("pairs", base+safety+conditions(["pairs"], minimum=False)),
                  all_pooled=test("calls", base+all_calls+conditions(phases, names=["total"])),
                  all_phases=test("calls", base+all_calls+conditions(phases)))
    relaxed = (conditions(phases, safety=False) +
               conditions(phases, minimum=False, names=("r05", "r06")) +
               conditions([q for q in phases if q!="q1"], minimum=False, names=("r04",)))
    report["except_r04_q1_e"] = test("calls", base+all_calls+relaxed)
    for group in transitions:
        report["no_"+group] = test("calls", safety+conditions([k for k in transitions if k != group]))
        report["only_"+group] = test("calls", safety+conditions([group]))
    for group in phases:
        report[group] = dict(n=n["total", group],
                             with_e=test(group, base+safety+conditions([group], minimum=False)),
                             **test(group, base+safety))
    for src in SOURCES:
        report[src] = dict(n=n[src, "calls"],
                           **test("calls", base+safety, src))
    return report


def diagnostics(data):
    sizes, counts, pairs, starts, pops = data
    prev = load("results446c.json")
    combined = {k:v.copy() for k,v in pops.items()}
    for _, q, key, w, _ in starts:
        if key is not None and w is None:
            combined.setdefault(key, Counter())[q] += 1
    def collisions(pop):
        disputed = [v for v in pop.values() if len(v)>1]
        return dict(keys=len(pop), conflicts=len(disputed),
                    conflicting_cases=sum(sum(v.values()) for v in disputed),
                    total=sum(sum(v.values()) for v in pop.values()),
                    # These errors are forced only under compulsory singletons.
                    errors_forced=sum(sum(v.values())-max(v.values()) for v in disputed),
                    different_labels=dict(sorted(Counter(
                        ",".join(str(q) for q in sorted(v)) for v in disputed).items())))
    out = dict(disputes=collisions(pops), combined=collisions(combined),
               identical_opposite=sum(int(k[0]==k[1] and q!=0) for _,q,k,_ in pairs),
               identical_both_seconds_fail=sum(int(k[0]==k[1] and q!=0 and
                   m[0]!=1 and m[1]!=1<<q) for _,q,k,m in pairs))
    for src in (*SOURCES, "total"):
        selected = SOURCES if src=="total" else (src,)
        subgroup = [(q,m) for s,q,_,m in pairs if s in selected]
        old = prev["cuts"][src]
        def checked(label, n, h, e):
            control = old["disputed_"+label]
            require((control["n"],control["weighted_h"],control["weighted_e"]) == (n,h,e))
            return dict(n=n, forced_e=e, max_h=h, need=n-n//5, limit=n//20)
        block = dict(first={tag:sum(counts[s,tag] for s in selected) for tag in
                           ("known_first","known_second","paired_first","cross_deadline")},
                     transitions=[sum(sizes[s,q] for s in selected) for q in range(6)])
        block["pairs"] = checked("pairs",len(subgroup),
                               sum(m==(1,1<<q) for q,m in subgroup),
                               sum(not (m[0]&1 and m[1]&(1<<q)) for q,m in subgroup))
        for q in range(1,6):
            masks = [m[1] for state,m in subgroup if state == q]
            block["q"+str(q)] = checked("q"+str(q),len(masks),
                                      sum(m==1<<q for m in masks),
                                      sum(not m&(1<<q) for m in masks))
        out[src] = block
    return out


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"], ["--verify"]))
    data = collect()
    report = dict(counts=diagnostics(data), ideal=measure(data,False), weighted=measure(data,True))
    require(all(report[q]["feasible"]["witness_value"] >= 1856 for q in ("ideal","weighted")))
    require(report["weighted"]["both"]["upper"] < 928)
    if sys.argv[1:] == ["--collect"]:
        with (HERE/"limit447.json").open("x", encoding="utf-8", newline="\n") as f:
            json.dump(report, f, sort_keys=True, indent=1)
            f.write("\n")
    require(load("limit447.json") == report)
    print({q:report[q]["feasible"] for q in ("ideal","weighted")})
