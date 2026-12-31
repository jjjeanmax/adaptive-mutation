"""388. Predict without the current key. Score transitions on fixed IAM cohorts."""
from collections import Counter
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import iam381 as prior
from phase_session_check388 import CheckedHistory, Checks

old = prior.old
RULES = Checks._fields[:-1]
SEAL = HERE / "seal388.json"
RESULTS = HERE / "results388.json"


def forecast(rows):
    banks = [(CheckedHistory(), prior.ChannelHistory()) for _ in prior.VIEWS]
    for stamp, raw in groupby(rows, key=lambda e: e[0]):
        bucket = list(raw)
        for _, u, _, act, _, device, channel in bucket:
            warning = act == "flag_session_mismatch"
            yield tuple(op.check_current(stamp, u, device, warning,
                                         ch.predict(stamp, u, channel).repeated)
                        for op, ch in banks)
        for mode, (op, ch) in zip(prior.VIEWS, banks, strict=True):
            batch = bucket
            if mode == "no_end":
                batch = [e for e in bucket if e[3] not in old.CLOSE]
            if (mode == "loss" and stamp % 32 < 4) or (mode == "outage" and stamp % 480 < 60):
                batch = []
            op.ingest(stamp, [(u, k, a, b, d) for _, u, k, a, b, d, _ in batch])
            ch.ingest(stamp, [(u, k, a, b, c) for _, u, k, a, b, _, c in batch])


def score(data, answers, control):
    # All following operations including cohort assignment are scoring-only.
    sizes = Counter(e[1] for e in data if e[3] != "log_in")
    largest = max(sizes.values())
    top, = [u for u, n in sizes.items() if n == largest]
    cells, actors = {}, {}
    for tags, item, forecasts in zip(prior.annotate(data), data, answers, strict=True):
        if tags is None:
            continue
        actor, key = item[1:3]
        groups = [g for g in tags if g in ("all", "early", "late", "context_warning",
                  "same_second", "available", "unavailable", "miss_same_channel_prior")]
        if actor != top:
            groups.append("without_largest_actor")
        if forecasts[0].candidates > 1:
            groups.extend(("multiple", tags[1] + "_multiple",
                           "multiple_warning" if "context_warning" in tags else "multiple_regular",
                           "multiple_tied" if "same_second" in tags else "multiple_no_tie"))
        positions = []
        for vi, values in enumerate(forecasts):
            ids = [2 if v is None else int(v != key) for v in values[:-1]]
            for mi, x in enumerate(ids):
                positions.append((vi * len(RULES) + mi) * 9 + ids[0] * 3 + x)
        for g in groups:
            if g not in cells:
                cells[g] = [0] * (len(prior.VIEWS) * len(RULES) * 9)
                actors[g] = set()
            actors[g].add(actor)
            row = cells[g]
            for p in positions:
                row[p] += 1
    out = {}
    for g, vector in sorted(cells.items()):
        n = sum(vector[:9])
        row = out[g] = dict(n=n, actors=len(actors[g]))
        for vi, mode in enumerate(prior.VIEWS):
            for mi, name in enumerate(RULES):
                p = (vi * len(RULES) + mi) * 9
                mat = vector[p:p+9]
                counts = [sum(mat[j::3]) for j in range(3)]
                old.check(sum(counts) == n, "bad total")
                row[mode + "/" + name] = dict(counts=counts, transitions=mat)
                if mi == 0 and g in control:
                    before = control[g]
                    old.check((before["n"], before["actors"]) == (n, len(actors[g])),
                              "cohort changed")
                    old.check(before[mode + "/fallback"]["counts"] == counts,
                              "381 mismatch")
    return out


def committed(seal, wait):
    for _ in range(450 if wait else 1):
        proc = subprocess.run(["git", "show", "HEAD:./" + SEAL.name],
                              cwd=HERE, capture_output=True)
        if proc.returncode == 0:
            old.check(json.loads(proc.stdout) == seal, "different committed seal")
            return
        if wait:
            time.sleep(2)
    raise RuntimeError("commit seal388.json before scoring")


def main(mode):
    old.check(mode in ("--collect", "--score", "--verify"), "bad mode")
    if mode == "--collect":
        old.check(not SEAL.exists() and not RESULTS.exists(), "preserve existing results")
    if mode != "--verify":
        old.check(not RESULTS.exists(), "preserve results")
    doc = json.loads(prior.RESULTS.read_bytes())
    data, meta = old.fetch()
    reference = old.digest(data)
    old.check(reference == doc["seal"]["reference"] and
              meta["sha256"] == doc["seal"]["source"], "different reference")
    answers = list(forecast(data))
    seal = dict(source=meta["sha256"], reference=reference, n=len(answers),
                predicted=old.digest(answers), methods=list(RULES), views=list(prior.VIEWS))
    if mode == "--collect":
        prior.save(SEAL, seal)
        print("predictions sealed, waiting for commit", flush=True)
    old.check(seal == json.loads(SEAL.read_bytes()), "different seal")
    committed(seal, mode == "--collect")
    output = dict(order=["correct", "wrong", "unknown"], seal=seal,
                  groups=score(data, answers, doc["groups"]))
    if mode == "--verify":
        old.check(output == json.loads(RESULTS.read_bytes()), "different replay")
    else:
        prior.save(RESULTS, output)
    print("checked", len(data), len(output["groups"]))


if __name__ == "__main__":
    main(*sys.argv[1:])
