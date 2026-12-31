"""Cross-check published counts against direct execution and explore simple controls."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify378 as ref


def audit():
    data = json.loads((HERE / "results378.json").read_text(encoding="utf8"))
    grid = data["compliance"]["rules"]
    flags, different, roles = ref.binary_grid()
    pairs = data["compliance"]["paired"]
    assert pairs["conflict"] == different
    assert (pairs["routine_errors_if_conflict_is_incident"]
            + pairs["incident_errors_if_compatible_is_routine"]
            == roles["mismatch_means_incident"]["excluded"])
    for rule, name in {"constant": "constant", "free": "independent",
                       "one_change": "one_reset_anywhere", "first": "first",
                       "path": "window", "wrong_window": "mirrored",
                       "late": "late_abstain",
                       **{f"lost_{i}": f"missing{i}" for i in range(1, 5)}}.items():
        x, y = grid[rule], flags[name]
        assert x["n"] == y["n"] and x.get("correct", 0) == y["exact"]
        assert x.get("false_conflict", 0) + x.get("missed_conflict", 0) == y["excluded"]
    guesses, empty = ref.next_choice()
    measured = data["mechanisms"]
    for rule, name in {"cell": "cell377", "path": "window", "exact_cut": "known",
                       "lost_last": "missing4", "stale": "silent", "reset": "new_edition"}.items():
        assert all(measured[rule][k] == v for k, v in guesses[name].items())
    assert measured["stale"]["conflict"] == empty
    print("Match: binary grid, roles, mechanisms. Further checks:", ref.more_revisions())


def controls():
    # Exploratory. Ignoring the revision and taking just the last one/two choices.
    # This can cross the true revision if it changes later than in the main plan.
    counts = Counter()
    for lines, pairs, z in ref.bases377():
        cell = {u for u in ref.DOMAIN if round(u/3) == round(z/3)}
        other = {-u for u in cell}
        actual = ref.mechanism(lines, pairs, z)
        def choices(values):
            return {ref.mechanism(lines, pairs, v) for v in values}
        for cut in (1, 2, 3):
            visible = tuple(ref.response(q, -z if i < cut else z)
                            for i, q in enumerate(ref.ANCHORS))
            joint = ref.reference(ref.ANCHORS, visible, ((1, 3),))
            for method, support in [
                    ("window", joint),
                    ("last", ref.reference(ref.ANCHORS[-1:], visible[-1:], ())),
                    ("two", ref.reference(ref.ANCHORS[-2:], visible[-2:], ()))]:
                both = cell & support
                answer = choices(both or cell)
                counts[(cut, method, "exact")] += int(answer == {actual})
                counts[(cut, method, "excluded")] += int(actual not in answer)
                counts[(cut, method, "conflict")] += int(not both)
                counts[(cut, method, "different")] += int(answer != choices(cell & joint))
            if cut == 2:
                if z == 0:
                    counts["no_change"] += 1
                elif not joint & other:
                    counts["detected_change"] += 1
                else:
                    counts["undetected_change"] += 1
                    counts["wrong_despite_compatibility"] += int(
                        ref.mechanism(lines, pairs, -z) not in choices(joint & other))
    for cut in (1, 2, 3):
        for method in ("window", "last", "two"):
            print(cut, method, [counts[(cut, method, k)]
                                for k in ("exact", "excluded", "conflict", "different")])
    print({k: v for k, v in counts.items() if isinstance(k, str)})


if __name__ == "__main__":
    audit()
    controls()
