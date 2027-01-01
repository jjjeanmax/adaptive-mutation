"""Read only structural metadata and unlabeled records. No fitting or scoring."""
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import re
import sys
import unicodedata

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture454c as c


def unique(pairs):
    obj = dict(pairs)
    c.require(len(obj) == len(pairs))
    return obj


def clean(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def check(line):
    # The pinned files put the silver annotation fields before the steps array.
    # Parse the complete unlabeled JSON object, never decoding the annotations.
    end = re.search(rb',\s*"v2_', line)
    opening = c.STEPS.search(line)
    c.require(end is not None and opening is not None and end.start() < opening.start())
    unlabeled = line[:end.start()] + line[opening.start():]
    row = json.loads(unlabeled, object_pairs_hook=unique)
    c.require(set(row) == {"source_model", "trajectory_id", "task", "num_steps", "steps"})
    k = row["source_model"], row["trajectory_id"]
    c.require(k == c.key(line))
    task = row["task"]
    q = task["question"]
    prefix = "" if "multi_turn" in task["subset"] else q.strip().partition("\n")[0]
    expected_question = (task["task_id"], clean(q), clean(prefix))
    field = c.TASK.match(line, c.KEY.match(line).end())
    c.require(field is not None and field.end() < end.start())
    c.require(tuple(map(json.loads, field.groups())) == (task["task_id"], task["subset"], q))
    c.require(c.question(line) == expected_question == c.question(line[:field.end()]))
    steps = row["steps"]
    c.require(isinstance(steps, list))
    stats = Counter(rows=1, question_checked=1, question_withheld=int(not prefix),
                    empty_steps=int(not steps), first_step_checked=0, multiple_markers=0,
                    no_marker=0, blank_action=0, boundary_mismatch=0, value_mismatch=0)
    if not steps:
        c.require(c.observe(line) == ("missing", "", ""))
        return k, stats
    step = steps[0]
    c.require(step["step_id"] == "1")
    # Independent byte boundary from the standard JSON parser. The classifier
    # must return the same values even with every byte past this boundary gone.
    rest = line[opening.end():].lstrip().decode("utf-8")
    decoded, cut = json.JSONDecoder(object_pairs_hook=unique).raw_decode(rest)
    c.require(decoded == step)
    first = rest[:cut].encode("utf-8")
    a = c.ACTION.search(first)
    e = c.EVENT.search(first)
    c.require(a is not None and e is not None and a.end() < e.start())
    action, event = step["action_text"], step["event_type"]
    c.require(json.loads(a[1]) == action and json.loads(e[1]) == event)
    marks = list(re.finditer(r"(?m)^[ \t]*\[toolCall ([a-z0-9_]+)\]", action))
    text = action[:marks[1].start()] if len(marks) > 1 else action
    expected = event, text.strip(), marks[0][1] if marks else ""
    c.require(c.observe(line) == expected == c.observe(line[:opening.end()] + first))
    stats.update(first_step_checked=1, multiple_markers=int(len(marks) > 1),
                 no_marker=int(not marks), blank_action=int(not text.strip()))
    return k, stats


def audit():
    # human_keys reads only the two key fields, split and subset via anchored
    # matches. Human verdicts and silver targets do not enter this audit.
    index = c.human_keys()
    groups = {name: Counter() for name in ("test", "train", "gold300", "supp140", "control440")}
    seen = set()
    for split in ("test", "train"):
        for line in BytesIO(c.source(split)):
            k, counts = check(line)
            c.require(k not in seen)
            seen.add(k)
            groups[split].update(counts)
            if k in index:
                s, subset = index[k]
                c.require(s == split)
                groups[subset].update(counts)
                groups["control440"].update(counts)
    c.require(set(index) <= seen)
    for name, n in zip(groups, (2646, 23857, 300, 140, 440), strict=True):
        counts = groups[name]
        c.require(counts["question_checked"] == counts["rows"] == n)
        c.require(counts["first_step_checked"] + counts["empty_steps"] == n)
    return dict(revision=c.REV, pins=c.PINS, groups=groups)


if __name__ == "__main__":
    result = audit()
    path = HERE / "audit454c.json"
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if path.exists():
        c.require(path.read_text(encoding="utf-8") == payload)
    else:
        with path.open("x", encoding="utf-8", newline="\n") as f:
            f.write(payload)
    print(result["groups"]["control440"])
