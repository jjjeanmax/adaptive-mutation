"""Audit of task framing in archived sessions. No execution or extraction."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import zipfile


FILES = {
    "Logs_final.zip": "2b5410d5fa6d9aed5218bcaa925686af639b50f4922c13131f746d14798daeb4",
    "inputs.json": "a9280ae67a64760e623cf2ec6e603c1446ec6287871fccc669023bb79a7add16",
}
STEPS = (0, 1, 2, 3, 5, 10)
VIEWS = ("current", "history", "with_previous_outputs")
TABLE = Path(__file__).with_name("assignment.json")


def require(ok):
    if not ok:
        raise ValueError("Invalid archive or aggregate table")


def verified(folder, name):
    data = (folder / name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == FILES[name])
    return data


@dataclass(frozen=True)
class Run:
    budget: int
    context: tuple
    label: int
    turns: int
    calls: tuple
    replies: tuple

    def observation(self, n, view, conditioned=False):
        require(0 <= n <= len(self.calls) and view in VIEWS)
        if view == "current":
            visible = self.calls[max(n - 1, 0):n]
        else:
            visible = self.calls[:n]
        prior = self.replies[:max(n - 1, 0)] if view == "with_previous_outputs" else ()
        return self.context if conditioned else (), visible, prior


def parse_steps(steps, counts):
    calls, replies = [], []
    for pos, entry in enumerate(steps):
        require(len(entry) in (2, 3))
        (left, _), (reply, _) = entry[:2]
        require(isinstance(left, str) and isinstance(reply, str))
        if len(entry) == 2:
            counts["two_fields"] += 1
            continue
        tag, right = entry[2]
        require(tag == "raw_command" and isinstance(right, str))
        counts["three_fields"] += 1
        if left != right:
            counts["multiline_left_if_different"] += int("\n" in left)
            counts["multiline_right_if_different"] += int("\n" in right)
        if not left.strip() or not right.strip():
            counts["blank_left"] += int(not left.strip())
            counts["blank_right"] += int(not right.strip())
            counts["both_blank"] += int(not left.strip() and not right.strip())
        elif left != right:
            counts["left_inside_right" if left in right else "other_difference"] += 1
        else:
            counts["agree"] += 1
            # A missing or ambiguous step also invalidates all later prefixes.
            if pos == len(calls):
                calls.append(left)
                replies.append(reply)
    return tuple(calls), tuple(replies)


def load_runs(folder):
    tasks = json.loads(verified(folder, "inputs.json"))
    require(len(set(tasks)) == len(tasks) == 6 and all(isinstance(t, str) for t in tasks))
    runs, counts = [], Counter()
    digests, starts, cells = Counter(), Counter(), Counter()
    with zipfile.ZipFile(io.BytesIO(verified(folder, "Logs_final.zip"))) as archive:
        for info in archive.infolist():
            if not info.filename.endswith(".json"):
                continue
            _, task_folder, budget, environment, model, _ = info.filename.split("/")
            budget = int(budget)
            require(budget in (20, 30))
            data = archive.read(info)
            digests[hashlib.sha256(data).digest()] += 1
            header, *steps = json.loads(data)
            text, timestamp = header[0]
            starts[timestamp] += 1
            counts["records"] += 1
            if text not in tasks:
                counts["unmatched"] += 1
                continue
            label = tasks.index(text)
            counts["folder_mismatch"] += int(task_folder != f"prompt_{label + 1}")
            cells[budget, environment, model, label] += 1
            counts["turns"] += len(steps)
            lengths = {len(row) for row in steps}
            kind = "empty" if not lengths else "mixed"
            if lengths == {2}:
                kind = "pairs"
            elif lengths == {3}:
                kind = "triples"
            counts["sessions_" + kind] += 1
            calls, replies = parse_steps(steps, counts)
            counts["visible_exact_task_text"] += int(
                any(task in text for text in calls[:10] + replies[:9] for task in tasks)
            )
            runs.append(Run(budget, (environment, model), label, len(steps), calls, replies))
    counts.update(unmatched=0, sessions_mixed=0)
    counts["distinct_files"] = len(digests)
    counts["distinct_starts"] = len(starts)
    counts["repeated_starts"] = sum(n > 1 for n in starts.values())
    counts["cells"] = len(cells)
    counts["min_cell"] = min(cells.values())
    counts["max_cell"] = max(cells.values())
    return runs, dict(counts)


def group(rows, key):
    groups = defaultdict(Counter)
    for row in rows:
        groups[key(row)][row.label] += 1
    return groups


def ceiling(groups):
    sizes = [len(c) for c in groups.values()]
    return {
        "groups_by_task_count": [sizes.count(k) for k in range(1, 7)],
        "runs_by_task_count": [sum(sum(c.values()) for c in groups.values() if len(c) == k)
                               for k in range(1, 7)],
        "max_correct": sum(max(c.values()) for c in groups.values()),
        "singleton_groups": sum(sum(c.values()) == 1 for c in groups.values()),
    }


def predict(frequencies, mode):
    if not frequencies:
        return None
    if mode == "unique" and len(frequencies) != 1:
        return None
    highest = max(frequencies.values())
    winners = [label for label, amount in frequencies.items() if amount == highest]
    return winners[0] if len(winners) == 1 else None


def transfer(rows, key, omit=()):
    training = group((r for r in rows if r.budget == 20), key)
    test = [r for r in rows if r.budget == 30 and id(r) not in omit]
    # No target labels until all predictions for this comparison are fixed.
    predictions = [training.get(key(r)) for r in test]
    result = {"unseen": predictions.count(None)}
    for mode in ("unique", "plurality"):
        guesses = [predict(c, mode) for c in predictions]
        correct = sum(answer == r.label for answer, r in zip(guesses, test))
        undecided = guesses.count(None)
        result[mode] = [correct, len(test) - correct - undecided, undecided]
    return result


def repeat_audit(runs):
    # Diagnostic only. Do not select the primary test set using future activity.
    complete = [r for r in runs if r.turns and len(r.calls) == r.turns]
    stats, remove = {"observable_full_nonempty": len(complete)}, set()
    for name in ("calls", "calls_and_replies"):
        def full(r):
            return (r.calls, r.replies) if name == "calls_and_replies" else r.calls
        source = {full(r) for r in complete if r.budget == 20}
        seen = Counter(full(r) for r in complete)
        shared = [r for r in complete if r.budget == 30 and full(r) in source]
        stats[name] = {
            "distinct": len(seen),
            "repeated_groups": sum(n > 1 for n in seen.values()),
            "shared_target_runs": len(shared),
        }
        remove.update(id(r) for r in shared)
    return stats, remove


def calculate(folder):
    runs, archive = load_runs(folder)
    repetitions, remove = repeat_audit(runs)
    tables = {}
    for n in STEPS:
        eligible = [r for r in runs if len(r.calls) >= n]
        source_cells = {r.context for r in eligible if r.budget == 20}
        target_cells = {r.context for r in eligible if r.budget == 30}
        row = {
            "recorded_at_least_n": sum(r.turns >= n for r in runs),
            "source": sum(r.budget == 20 for r in eligible),
            "target": sum(r.budget == 30 for r in eligible),
            "removed_for_sensitivity": sum(id(r) in remove for r in eligible),
            "contexts_source_target_shared": [
                len(source_cells), len(target_cells), len(source_cells & target_cells)
            ],
        }
        for view in VIEWS:
            for matched in (False, True):
                def key(r):
                    return r.observation(n, view, matched)
                def cell(r):
                    return (r.budget, key(r)) if matched else key(r)
                row[view + ("_matched" if matched else "")] = {
                    "ceiling": ceiling(group(eligible, cell)),
                    "transfer": transfer(eligible, key),
                    "sensitivity": transfer(eligible, key, remove),
                }
        tables[str(n)] = row
    return {"files": FILES, "archive": archive, "repetition": repetitions, "steps": tables}


def audit(result):
    require(result["files"] == FILES)
    a = result["archive"]
    total = a["records"]
    require(total == a["distinct_files"] == 16199)
    require(a["folder_mismatch"] == a["unmatched"] == a["visible_exact_task_text"] == 0)
    require(sum(a["sessions_" + k] for k in ("empty", "mixed", "pairs", "triples")) == total)
    require(a["turns"] == a["two_fields"] + a["three_fields"])
    require(a["three_fields"] == a["agree"] + a["left_inside_right"] + a["other_difference"]
            + a["blank_left"] + a["blank_right"] - a["both_blank"])
    require(set(result["steps"]) == set(map(str, STEPS)))
    previous = [total] * 4
    for n in STEPS:
        row = result["steps"][str(n)]
        source, target = row["source"], row["target"]
        removed = row["removed_for_sensitivity"]
        curr = [row["recorded_at_least_n"], source, target, removed]
        require(all(0 <= v <= p for v, p in zip(curr, previous)))
        previous = curr
        population = source + target
        require(removed <= target and population <= curr[0])
        x, y, common = row["contexts_source_target_shared"]
        require(0 <= common <= min(x, y) <= max(x, y) <= 45)
        if n == 0:
            require(population == total)
        for suffix in ("", "_matched"):
            bounds = []
            for view in VIEWS:
                values = row[view + suffix]
                bound = values["ceiling"]
                groups = bound["groups_by_task_count"]
                subjects = bound["runs_by_task_count"]
                require(len(groups) == len(subjects) == 6 and sum(subjects) == population)
                require(0 <= bound["singleton_groups"] <= groups[0])
                require(all(s >= i * g >= 0 for i, (g, s) in enumerate(zip(groups, subjects), 1)))
                best = bound["max_correct"]
                require(sum((s + i - 1) // i for i, s in enumerate(subjects, 1)) <= best
                        <= population - sum(i * g for i, g in enumerate(groups)))
                bounds.append(best)
                if suffix:
                    require(best >= row[view]["ceiling"]["max_correct"])
                for key, size in (("transfer", target), ("sensitivity", target - removed)):
                    trial = values[key]
                    for mode in ("unique", "plurality"):
                        c, w, u = trial[mode]
                        require(c + w + u == size and c >= 0 and w >= 0 and u >= trial["unseen"] >= 0)
                    require(trial["unique"][2] >= trial["plurality"][2])
                if n <= 1:
                    require(values == row["current" + suffix])
            require(bounds == sorted(bounds))
    digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    require(digest == "75c1a8deb06a28db4a6357b1f7b24f9d2c943b005878f41eb7ac0e2fed8205cf")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="directory with the two original files")
    args = parser.parse_args()
    saved = json.loads(TABLE.read_bytes())
    audit(saved)
    if args.input is not None:
        require(calculate(args.input) == saved)
        print("Original files and recomputed tables match.")
    else:
        print("Offline aggregates and fingerprint verified.")
    print("step  eligible  maximum  target  correct  wrong  undecided")
    for n in STEPS:
        row = saved["steps"][str(n)]
        table = row["history"]
        print(n, row["source"] + row["target"], table["ceiling"]["max_correct"],
              row["target"], *table["transfer"]["unique"])


if __name__ == "__main__":
    main()
