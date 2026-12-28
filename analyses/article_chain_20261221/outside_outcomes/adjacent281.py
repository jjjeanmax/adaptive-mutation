"""Offline retrospective check of parallel publication steps in release61.

Counts describe the presence of evidence, never authority, delivery or a phase.
The label applies to an entire release. Six steps are not six incidents.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().with_name("release61")))
from collect61 import HERE, PACKAGES, VERSIONS, check, pin
from precursor import SNAPSHOT, compare, evidence
from review61 import CASES, EARLIER, S, forecast, ns


def archive(name, expected):
    data = json.loads((HERE / name).read_bytes())
    check(pin(data) == expected, "changed release61 input: " + name)
    return data


def inputs():
    october = archive("evidence.json", "37de31aefda549562cdaf530ee04db1d145ceb7ec47142b196eee160d2eda2c6")
    earlier = archive("preceding.json", "a719cd23fa8e66459478ed21820ec8fcf475d64f522ac0dcaa099cb688c5fb43")
    pages = archive("precursors.json", SNAPSHOT)
    first = forecast(october, VERSIONS, earlier["parallel"])
    second = forecast(earlier, EARLIER, earlier["parallel"])
    check(pin([first, second]) == "0f97ffbee6520183e0b0052d871e42daa835eb7e46020f87191f366a2f680b71")
    tasks = first + second
    check(len(compare(tasks, pages)) == 17 and len(tasks) == 102)
    check(all(not (t["build_before"] or t["publish_before"]) for t in tasks))
    receipts = [r for source in (october, earlier) for r in source["receipts"]
                if r["package"] in PACKAGES[:-1]]
    check(len(receipts) == len(tasks))
    return tasks, receipts, [r for page in pages for r in page["rows"]]


def observe(task, receipts, starts, case):
    # Match the attempted run, not just its commit. Exclude the current product.
    peers = [r for r in receipts if r["run"] == task["run"] and r["attempt"] == task["attempt"]
             and r["commit"] == task["commit"] and r["branch"] == "refs/heads/" + task["branch"]
             and r["package"] != task["package"]]
    check(len(peers) == 5 and {r["package"] for r in peers} == set(PACKAGES[:-1]) - {task["package"]})
    tick = ns(task["step_started"])
    delay, skew = CASES[case]

    def before(event_ns):
        # Latest possible time in that second, with uncertainty on both clocks.
        return event_ns + S - 1 + (delay + 2 * skew) * S < tick

    base = evidence(task, starts, case)["either"]  # PyPI start OR crates.io record
    cli = any(r["workflow"] == "cli" and r["attempt"] == 1 and r["run"] != task["run"]
              and r["commit"] == task["commit"] and r["branch"] == task["branch"]
              and before(ns(r["start"])) for r in starts)
    leads = tuple(sorted(tick - r["build_log"][1] * S for r in peers if before(r["build_log"][1] * S)))
    posted = any(before(r["publish_log"][1] * S) for r in peers)
    built = bool(leads)
    return (base, cli, built, posted, base or cli, base or built, base or posted), leads


def replay():
    tasks, receipts, starts = inputs()
    # 'recorded' has no measured delivery. Do not count unknown values as zeros.
    flags = {case: [observe(t, receipts, starts, case) for t in tasks]
             for case, assumption in CASES.items() if assumption is not None}
    labels = archive("outcomes.json", "33c67074578e26c3312230694a78986f3070ceb7e3b5dc3620bdd9598bc7a37a")
    affected = set(labels["affected"])
    controls = set(labels["controls"]) | set(EARLIER)
    check(len(affected) == 1 and len(controls) == 16 and affected.isdisjoint(controls))
    check(affected | controls == {t["version"] for t in tasks})

    # Find collisions without selecting a version or platform by hand. A peer's
    # platform is deliberately outside this projection and may differ in a pair.
    matches = set()
    for group in (controls, affected):
        candidates = [t["package"] for t, (f, gaps) in zip(tasks, flags["assume0"])
                      if t["version"] in group and not (f[0] or f[1] or f[3]) and gaps == (S,)]
        check(len(candidates) == 1)
        matches.update(candidates)
    check(len(matches) == 1)

    print("case group steps base cli peer_build peer_publish base+cli base+build base+publish")
    for case, observations in flags.items():
        for group, versions in (("controls", controls), ("affected", affected)):
            rows = [f for t, (f, _) in zip(tasks, observations) if t["version"] in versions]
            check(len(rows) == 6 * len(versions))
            print(case, group, len(rows), *(sum(column) for column in zip(*rows)))
    print("Same platform, no base/CLI/peer publication, one peer build 1 s earlier: 1 pair (assume0).")
    print("All additions use OR. No measured delivery, task authorization or phase labels.")


if __name__ == "__main__":
    replay()
