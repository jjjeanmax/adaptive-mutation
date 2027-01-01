"""Offline reconciliation of 436 with prior AgentLogs aggregates.

No estimator, network, fresh collection or raw-data access. Equal totals
check scope and accounting, not the identity of rows or the validity of labels.
"""
from pathlib import Path
import json
from fractions import Fraction


ROOT = Path(__file__).resolve().parent
MODES = ('full', 'delay1', 'delay10', 'loss8')
NAMES = ('last', 'fifo', 'lifo', 'agree', 'single')
CUTS = ('all/same', 'all/new', 'recent/same', 'recent/new')


def read(file):
    return json.loads((ROOT / file).read_text(encoding="utf-8"))


def check(fact, where):
    if not fact:
        raise ValueError(where)


def counts(row, length):
    check(len(row) == length and all(type(x) is int and x >= 0 for x in row), row)


def reconcile():
    q = read("queue436.json")
    b = read("agent436b.json")
    prior = read("agent_run_evidence/result.json")
    rows, runs, refs, pairs = prior["rows"], prior["all_runs"], b["references"], b["pairs"]
    sealed = read("sealqueue436.json")
    check(q["seal"] == sealed and sealed["methods"] == list(NAMES), "seal")
    check(q["units"] == ["correct", "wrong", "unknown"], "unit columns")
    check(q["pairs"] == ["n", "both_tasks_exact", "wrong_pair", "wrong_relation",
                         "unknown_relation", "wrong_current_task"], "pair columns")
    check(b["revision"] == prior["revision"] and not prior["independent_reference"], "source")
    n = sealed["runs"]
    check(n == refs["complete"] == pairs["runs"] == rows["runs"] == runs["total"]
          == rows["sessions_matching_run"] == 554496, "run counts")
    check(refs["tasks"] == rows["tasks"] and refs["strict"] == runs["strict_key"]["correct"],
          "source links")
    check(refs["no_key"] == rows["sessions_without_key"]
          and refs["no_run"] == rows["sessions_with_key_but_no_run"]
          and n + refs["no_key"] + refs["no_run"] == rows["sessions"] == refs["sessions"],
          "missing links")
    check(0 < sealed["lost"] < refs["sessions"], "lost registrations")
    sizes = {}
    for cut in CUTS:
        group, label = cut.split("/")
        key = "recent_60s" if group == "recent" else group
        d = b["groups"][key][label]
        sizes[cut] = d["n"]
        check(all(sum(x) == d["n"] for x in d["scores"].values()), cut)
    check(sizes["all/same"] + sizes["all/new"] + pairs["unordered"]
          == pairs["adjacent"] == n - pairs["projects"], "adjacency")
    data = q["results"]
    check(set(data) == set(sealed["forecasts"]) == set(MODES), "modes")
    for mode, methods in data.items():
        check(set(methods) == set(NAMES), mode)
        for name, row in methods.items():
            context = (mode, name)
            check(set(row) == {"session", "task", *CUTS}, context)
            for unit in ("task", "session"):
                counts(row[unit], 3)
                check(sum(row[unit]) == n, (context, unit))
            correct, wrong, miss = row["task"]
            check(row["session"][0] <= correct and row["session"][2] >= miss, context)
            for cut in CUTS:
                a = row[cut]
                counts(a, 6)
                total, exact, misbound, wrong_relation, unknown, current_error = a
                check(exact + misbound + unknown == total == sizes[cut], (context, cut))
                check(wrong_relation <= misbound and current_error <= misbound + unknown,
                      (context, cut, "wrong-relation or current error"))
                if cut.startswith("recent"):
                    other = row[cut.replace("recent", "all")]
                    check(all(x <= y for x, y in zip(a, other)), (context, cut, "subset"))
                    check(misbound - wrong_relation <= other[2] - other[3], "subset right by chance")
            # Each later launch has at most one neighbour immediately before it.
            whole = (row["all/new"], row["all/same"])
            check(sum(a[5] for a in whole) <= wrong and sum(a[1] for a in whole) <= correct,
                  (context, "second endpoints"))
            check(sum(a[2] for a in whole) <= 2 * wrong and sum(a[4] for a in whole) <= 2 * miss,
                  (context, "both endpoints"))
        # Agree is defined only where both queues agree. Single entails last.
        for partial, broad in (("agree", "fifo"), ("agree", "lifo"), ("single", "last")):
            sub, full = methods[partial], methods[broad]
            for k in ("task", "session", *CUTS):
                indexes = (0, 1) if k in ("task", "session") else (1, 2, 3, 5)
                check(all(sub[k][i] <= full[k][i] for i in indexes), (mode, k, partial, broad))

    def legacy(name):
        return [runs[name][k] for k in ("correct", "wrong", "uncertain")]

    full = data["full"]
    check(full["single"]["session"] == legacy("unique_60s"), "unique 60 seconds")
    delta = [x - y for x, y in zip(full["last"]["session"], legacy("latest_60s"))]
    check(delta == [-753, -1774, 2527], "seconds vs milliseconds")
    print("Queue 436: 20 method/mode totals and 80 pair groups checked.")
    print("Session delta last seconds minus legacy ms (correct, wrong, unknown):", delta)
    print("FIFO correct session delta vs legacy:", full["fifo"]["session"][0] - legacy("latest_60s")[0])
    return data


def summarize(data):
    for mode in MODES:
        baseline = data[mode]["last"]
        for name in NAMES:
            row = data[mode][name]
            meets, better = [], []
            for cut in CUTS:
                n, exact, err, relation_error, unknown, _ = row[cut]
                accuracy, error = Fraction(exact, n), Fraction(relation_error, n)
                if accuracy >= Fraction(4, 5) and error <= Fraction(1, 20):
                    meets.append(cut)
                if exact > baseline[cut][1] and err <= baseline[cut][2]:
                    better.append(cut)
                if mode == "full" and name == "fifo":
                    print(cut, "exact %.3f%%, wrong relation %.3f%%, covered %.3f%%,"
                          " correctly compared despite wrong ID %d" %
                          (100 * accuracy, 100 * error, 100 * (n - unknown) / n, err - relation_error))
            print(mode, name, "pass 80/5", len(meets), "of 4, improved", len(better), "of 4")


if __name__ == "__main__":
    summarize(reconcile())
