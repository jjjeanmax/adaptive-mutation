"""Compare first-run evidence with reconstructed branch prefixes in UTC.

Only the *simulated* mode assumes full coverage and deterministic delivery
delays. No current-phase, actor, binary, code, secret or job log is read.
"""
from datetime import datetime
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from workflow_phase_review.task_trigger import Launch, Prefix, Change, Dispatches, match
from verify380 import CREATED, OLD, NEW, SECOND, MASTER, archived, check


def ts(value):
    return int(datetime.fromisoformat(value).timestamp())


def moment(month, day):
    return ts(f"2026-{month}-{day}Z")


def traces():
    # Project-local display keys for the frozen projection, not general
    # identities. No collisions in the chains used here. Production inputs
    # must carry full ids. Deletion events after all relevant cuts omitted.
    def parse(month, data):
        return [(moment(month, when), mode, before, after)
                for when, mode, before, after in map(str.split, data.strip().splitlines())]

    return {
        ("async", "master"): parse("06", """17T14:26:12 pr_merge db2a6fb6 af16b144
17T14:33:32 pr_merge af16b144 95dc0c03
17T15:05:17 pr_merge 95dc0c03 13d0f899
17T16:07:45 pr_merge 13d0f899 69c2fa18
17T16:14:29 pr_merge 69c2fa18 07d6a9fa
17T19:01:55 pr_merge 07d6a9fa 5fe91b0d
17T19:07:59 pr_merge 5fe91b0d 2b6f9772"""),
        ("async", "next"): parse("07", """14T05:42:28 branch_creation 00000000 14da44f7
14T05:46:04 force_push 14da44f7 ff010ef3
14T05:52:04 push ff010ef3 224b7fe9
14T07:05:39 force_push 224b7fe9 3eab3ec9
14T07:32:37 push 3eab3ec9 53debb4f
14T07:44:41 branch_deletion 53debb4f 00000000"""),
        ("pyxcp", "master"): parse("12", """07T00:34:47 pr_merge f3ff6ff2 d2e3fbcb
""" + MASTER + """
09T16:19:56 push 4d655913 0ab277ba
09T16:49:45 push 0ab277ba 50d5ff80"""),
    }


def role_free_examples():
    revision, first = archived()
    newer = json.loads((HERE / "external366.json").read_bytes())["pyxcp/0.31.2"]
    for project, ref, run, revision, created, step in (
            ("async", "master", 27713153814, "2b6f9772", moment("06", "17T19:08:10"),
             moment("06", "17T19:12:27")),
            ("pyxcp", "master", OLD, revision[:8], ts(CREATED[0]), ts(first)),
            ("pyxcp", "master", NEW, revision[:8], ts(CREATED[1]), ts(SECOND[1])),
            ("pyxcp", "master", newer["run"], newer["revision"][:8],
             moment("12", "09T16:20:00"), ts(newer["start"]))):
        key = (project, "queue", "epoch", ref, "utc", f"{run}/1")
        yield Launch(project, ref, revision, key, created, created, None,
                     "889088" if project == "pyxcp" else "Release", str(run), 1), step


def inspect(launch, step, prior, delay):
    timed = traces()[launch.project, launch.ref]
    chain = tuple(Change(str(t), x, y, kind, t, t+delay) for t, kind, x, y in timed
                  if t+delay < step)
    available = step-1
    # Explicit simulated assertion that *all* changes up to this time
    # arrived. A real archive provides no such delivery watermark.
    horizon = available-delay
    p = Prefix(launch.project, launch.ref, chain, horizon, available, True)
    delayed = Launch(**{**vars(launch), "received": launch.at+delay})
    independent = match(launch.binding, delayed, p, step)
    dispatches = Dispatches(tuple(Launch(**{**vars(x), "received": x.at+delay})
                                  for x in prior), available, True)
    tied = match(launch.binding, delayed, p, step, dispatches)
    unconfirmed = Prefix(launch.project, launch.ref, chain, horizon, available, False)
    real = match(launch.binding, delayed, unconfirmed, step, dispatches)
    check(real.status == "unsealed")
    arrivals = [e for e in chain if e.after == launch.revision and e.at < launch.at]
    early = [e for e in arrivals if e.received < launch.at]
    return dict(arrivals_before_created=len(early), arrivals_by_step=len(arrivals),
                already_seen_merge=any(e.mode in ("pr_merge", "merge_queue_merge")
                                       and e.after == launch.revision for e in chain),
                exact=independent.mode or independent.status,
                if_injective=tied.mode or tied.status, unsealed=real.status,
                later_change=tied.later_change_seen)


def compare():
    next_ref = traces()["async", "next"]
    check(all(a[0] < b[0] and a[3] == b[2] for a, b in zip(next_ref, next_ref[1:])))
    check(next_ref[1][1:] == ("force_push", "14da44f7", "ff010ef3"))
    check(next_ref[3][1:] == ("force_push", "224b7fe9", "3eab3ec9"))
    check(next_ref[3][0] < moment("07", "14T07:10:42") < next_ref[4][0])
    previous = {}
    out = {}
    for launch, step in role_free_examples():
        check(launch.at < step)
        key = launch.project, launch.ref, launch.workflow
        earlier = previous.setdefault(key, [])
        out[launch.run] = [inspect(launch, step, earlier, d) for d in (0, 1, 10, 60)]
        earlier.append(launch)
    repeated = out[str(NEW)]
    check([r["arrivals_before_created"] for r in repeated] == [2, 2, 1, 1])
    check(all(r["exact"] == "ambiguous" and r["if_injective"] == "force_push"
              and r["later_change"] for r in repeated))
    check(all(r["exact"] == "push" for run in (OLD, 48347658343) for r in out[str(run)]))
    check(all(r["exact"] == "pr_merge" for r in out["27713153814"]))
    return out


if __name__ == "__main__":
    result = compare()
    path = HERE / "results380.json"
    if sys.argv[1:] == ["--capture"]:
        with path.open("x", encoding="utf8", newline="\n") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
    check(result == json.loads(path.read_bytes()))
    for rid, group in result.items():
        print(rid, [x['arrivals_before_created'] for x in group],
              group[0]["exact"], group[0]["if_injective"], group[0]["unsealed"])
