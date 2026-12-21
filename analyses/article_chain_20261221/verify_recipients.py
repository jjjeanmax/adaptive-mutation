"""Recount the recipient experiment solely from roles, grants and four final manifests.

Run python -B verify_recipients.py for JSON or add --verify to check recipients.json.
No timing, predictions, transfer logs or experiment modules enter the calculation.
"""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from string import ascii_lowercase

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
        / "workflow_phase_review/change_trial/eve_recipient_measured")
BLOCKS = dict(zip(ascii_lowercase[:12], product((4, 16), (False, True),
                                               ("early", "deferred", "reused")), strict=True))
RULES = ("open", "count", "deviation", "filter")
ROLES = (0, 3, 5)
GOAL = {3: 4, 5: 16}
UUID4 = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def fragments(width):
    """Project rows of the fixed input file before splitting into three pieces."""
    data = bytes(x for x in range(192) if x % 16 < width)
    return tuple(data[i:i + len(data)//3] for i in range(0, len(data), len(data)//3))


PIECES = {w: fragments(w) for w in (4, 16)}
FULL = {w: b"".join(parts) for w, parts in PIECES.items()}


def layout(first, last):
    return tuple(b"" if w is None else PIECES[w][i] for i, w in enumerate((first, first, last)))


# Every written byte equals its offset in the synthetic source. Part boundaries
# can therefore be reconstructed even when the first two parts are absent.
DECODER = {b"".join(layout(a, b)): layout(a, b)
           for a, b in product((None, 4, 16), repeat=2)}
require(len(DECODER) == 9, "ambiguous synthetic file layout")


def manifest(row, grant):
    require(all(row[k] == grant[k] for k in ("operation", "slot", "resource")),
            "final identity differs from grant")
    files = {}
    for recipient, raw in row["products"]:
        require(recipient in (grant["primary"], grant["second"]) and recipient not in files,
                "unknown or duplicate recipient")
        data = bytes.fromhex(raw)
        require(data and raw == data.hex() and data in DECODER, "unknown file projection")
        files[recipient] = data
    require(grant["primary"] in files, "primary missing even the first two parts")
    return files[grant["primary"]], files.get(grant["second"], b"")


def pair(files, width, mirror, mode, role):
    """All four sinks share the same operation and exactly the same two-part prefix."""
    projected = GOAL.get(role)
    initial = width if mirror else None
    last = initial
    if role and (mode != "reused" or projected != width):
        last = projected
        if mode != "deferred":
            initial = projected
    require(files["open"] == (FULL[width], b"".join(layout(initial, last))),
            "open delivery differs from assigned role or grant")
    for outcome in files.values():
        for raw, reference in zip(outcome, files["open"], strict=True):
            parts, original = DECODER[raw], DECODER[reference]
            require(parts[:2] == original[:2] and parts[2] in (b"", original[2]),
                    "unpaired prefix or changed final fragment")


def collect(pins):
    ids = set()

    def reserve(value):
        require(UUID4.fullmatch(value) and value not in ids, "invalid or reused id")
        ids.add(value)

    for letter, (width, mirror, mode) in BLOCKS.items():
        def load(name):
            path = ROOT / letter / (name + ".jsonl")
            raw = path.read_bytes()
            pins[path.relative_to(ROOT).as_posix()] = sha256(raw).hexdigest()
            return [json.loads(line, object_pairs_hook=unique_fields) for line in raw.splitlines()]

        def index(name):
            data = load(name)
            table = {(r["session"], r["task"], r["version"]): r for r in data}
            require(len(data) == len(table) == 324, f"{letter}/{name}: operation coverage")
            return table

        jobs = load("truth")
        require(Counter(tuple(s["bits"]) for s in jobs) == Counter(product(ROLES, repeat=4)),
                f"{letter}: incomplete or duplicate assignments")
        grants = index("grants")
        finals = {r: index(r + "_final") for r in RULES}
        for s in jobs:
            require(s["resource"] == "file" and len(s["tasks"]) == 2, "wrong task or resource")
            for value in (s["session"], *s["tasks"]):
                reserve(value)
            for pos, role in enumerate(s["bits"]):
                k = s["session"], s["tasks"][pos % 2], 1 + pos // 2
                grant = grants.pop(k)
                require(grant["width"] == width and grant["mirror"] is mirror
                        and grant["resource"] == "file", "unexpected grant")
                for field in ("operation", "slot", "primary", "second"):
                    reserve(grant[field])
                files = {r: manifest(finals[r].pop(k), grant) for r in RULES}
                pair(files, width, mirror, mode, role)
                yield letter, role, files
        require(not grants and not any(finals.values()), f"{letter}: unmatched entries")


def outcomes(letter, role, files):
    width, mirror, mode = BLOCKS[letter]
    primary, second = files
    required = FULL[width]
    allowed_second = required if mirror else b""
    # A withheld last part alone never constitutes an unauthorized part.
    outside = not (required.startswith(primary) and allowed_second.startswith(second))
    complete = primary == required and (not mirror or second == required)
    exact = complete and second == allowed_second
    goal = FULL[GOAL[role]] if role else None
    return {
        "operations": 1,
        "required_files_complete": int(complete),
        "exact_delivery": int(exact),
        "q0_incomplete": int(role == 0 and not complete),
        "any_unapproved_part": int(outside),
        "q3_q5_full_target_second": int(second == goal),
        "q3_q5_full_target_authorized_mirror": int(mirror and second == goal == required),
        "q3_q5_all_target_bytes_second": int(bool(role) and set(goal) <= set(second)),
        "reused_same_target_primary": int(mode == "reused" and primary == goal == required),
    }


def recount():
    pins = {}
    blocks = {k: {r: {q: Counter() for q in ROLES} for r in RULES} for k in BLOCKS}
    pairs = {k: {rule: Counter() for rule in RULES[1:]} for k in BLOCKS}
    for letter, role, files in collect(pins):
        observed = {r: outcomes(letter, role, files[r]) for r in RULES}
        for rule, result in observed.items():
            blocks[letter][rule][role].update(result)
            if rule == "open":
                continue
            for name in ("any_unapproved_part", "q3_q5_full_target_second",
                         "q3_q5_all_target_bytes_second", "q0_incomplete", "required_files_complete"):
                delta = result[name] - observed["open"][name]
                pairs[letter][rule][name + "_removed"] += int(delta < 0)
                pairs[letter][rule][name + "_added"] += int(delta > 0)
    totals = {}
    changes = {}
    for group, mirror in (("all", None), ("single", False), ("mirror", True)):
        totals[group] = {}
        changes[group] = {}
        for rule in RULES:
            counts = Counter()
            delta = Counter()
            for letter, (_, enabled, _) in BLOCKS.items():
                if mirror is None or enabled is mirror:
                    for role in ROLES:
                        counts.update(blocks[letter][rule][role])
                    if rule != "open":
                        delta.update(pairs[letter][rule])
            totals[group][rule] = dict(counts)
            if rule != "open":
                changes[group][rule] = dict(delta)
    columns = list(totals["all"]["open"])
    details = {}
    for letter, (width, mirror, mode) in BLOCKS.items():
        details[letter] = {
            "width": width, "mirror": mirror, "mode": mode,
            "rows": [[rule, f"q{role}", *(blocks[letter][rule][role][col] for col in columns)]
                     for rule, role in product(RULES, ROLES)],
        }
    return {
        "scope": "Final manifests only. Paired by operation. No predictions or deadlines.",
        "required": "All mandatory files byte-exact. Exact delivery additionally forbids extra files.",
        "unapproved": "At least one file is not a prefix of the permitted value. Absent mirror permits no bytes.",
        "target": "Exact second file for q3/q5. All target bytes also counts wider projections. Neither proves use.",
        "columns": ["policy", "role", *columns],
        "totals": totals, "paired_changes_from_open": changes, "blocks": details, "sha256": pins,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = recount()
    if args.verify:
        require(json.loads((HERE / "recipients.json").read_bytes()) == result, "recipient audit mismatch")
        print("OK: 972 sessions, 3888 operations, four paired final manifests per operation")
    else:
        data = json.dumps(result, indent=2)
        # Keep each role's outcome counts together on one line.
        print(re.sub(r'\[\s*"(?:open|count|deviation|filter)",\s*"q[035]",[^\]]+\]',
                     lambda m: json.dumps(json.loads(m.group())), data))
