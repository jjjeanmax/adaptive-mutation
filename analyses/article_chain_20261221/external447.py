"""Passive release-history check. Fetch the registry metadata only, never packages."""
from datetime import datetime
from bisect import bisect_left
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.request

PACKAGE = "@7nohe/openapi-react-query-codegen"
# Public disclosure GHSA-9pvf-vcx3-x239. The owner states that earlier releases
# are unaffected. Only releases through 28 August UTC enter the evaluation.
AFFECTED = {
    "0.5.4", "0.5.5", "1.6.3", "1.6.4", "2.2.1", "2.2.2", "3.0.3", "3.0.4",
    "0.0.0-365d4eb738d3146583431948d3ba6e27a32556be",
    "0.0.0-ec7876d6c917dad516ba69bbfafc948b834bf0ab",
}


def check(condition):
    if not condition:
        raise ValueError("Check historical registry fields or published reference data")


def stamp(s):
    return round(datetime.fromisoformat(s).timestamp()*1000)


def fetch():
    request = urllib.request.Request("https://registry.npmjs.org/" + PACKAGE,
                                     headers={"User-Agent": "Lab02-public-metadata-review"})
    with urllib.request.urlopen(request, timeout=16) as response:
        data = response.read(2_000_001)
        check(response.status == 200 and len(data) <= 2_000_000)
    obj = json.loads(data)
    check(obj["name"] == PACKAGE)
    rows = sorted((stamp(t), k) for k, t in obj["time"].items()
                  if k not in ("created", "modified") and t < "2026-08-29")
    check(len(rows) == len({t for t, _ in rows}) == 72)
    return rows


def temporal(rows):
    # First half of the 62 controls defines the reference period.
    # No class, release number, or current removal/availability marker is read.
    times = [t for t, _ in rows]
    threshold = min(b-a for a, b in zip(times[:30], times[1:31], strict=True))
    notice = stamp("2026-08-28T20:18:44Z")  # public creation time of issue 217
    policies = {}
    def record(name, state):
        policies.setdefault(name, []).append(state)

    for i in range(31, len(times)):
        t = times[i]
        recent = t - times[i-1] < threshold
        # The end of this finite observation is the end of the disclosure day.
        for delay_s in (0, 30, 60, 90, 120, 180):
            warned = notice + delay_s*1000 < t
            record(f"notice_{delay_s}", warned)
            record(f"either_{delay_s}", warned or recent)
        for missing in (0, 1, 2):
            record(f"gap_without_last_{missing}", t-times[i-1-missing] < threshold)
        # A continuous flag uses the last visible record, without knowing
        # whether, when or what version will be published next. Evaluate this
        # flag at a fixed lead time before each archival publication.
        for horizon in (250, 10000, 30000, 60000):
            now = t - horizon
            j = bisect_left(times, now, 0, i)-1
            record(f"lead_ms_{horizon}", (j >= 0 and now-times[j] < threshold)
                   or notice < now)
    # Each registration opens a prospective warning interval, even when no
    # later registration occurs. Report this cost on the control interval.
    control_ms = times[61] - times[30]
    busy_ms = sum(min(threshold, times[i+1]-times[i]) for i in range(30, 61))
    return threshold, policies, control_ms, busy_ms


def counts(values, labels):
    return {"alert": sum(v and bad for v, bad in zip(values, labels, strict=True)),
            "false_alert": sum(v and not bad for v, bad in zip(values, labels, strict=True))}


def score():
    rows = fetch()
    threshold, policies, control_ms, busy_ms = temporal(rows)
    check({v for t, v in rows if t >= stamp("2026-08-28T00:00:00Z")} == AFFECTED)
    labels = [v in AFFECTED for _, v in rows[31:]]
    check(labels == [False]*31 + [True]*10)
    families = [bool(re.fullmatch("0[.]0[.]0-[0-9a-f]{40}", k)) for _, k in rows[31:]]
    check(sum(families) == 12)  # one more control was used in the reference half
    # First five and last five notifications are score-only incident partitions.
    report = {}
    for key, values in policies.items():
        report[key] = dict(**counts(values, labels),
                           first_group=sum(values[-10:-5]), second_group=sum(values[-5:]),
                           flagged_preview=counts([a and b for a,b in
                                                   zip(values, families, strict=True)], labels))
    return {
        "source_digest": hashlib.sha256(json.dumps(rows, separators=(",",":")).encode()).hexdigest(),
        "control_reference": 31, "control_test": 31, "incident_versions": 10,
        "control_period_ms": control_ms, "control_warning_ms": busy_ms,
        "gap_threshold_ms": threshold,
        "previews": counts(families, labels),
        "notice_to_publication_ms": [t-stamp("2026-08-28T20:18:44Z") for t, _ in rows[-10:]],
        "last_to_owner_confirmation_ms": stamp("2026-08-28T23:06:08Z")-rows[-1][0],
        "last_to_advisory_ms": stamp("2026-08-28T23:27:18Z")-rows[-1][0],
        "counts": report,
    }


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--verify"]):
        raise SystemExit("use --verify to compare against the recorded aggregates")
    result = score()
    if sys.argv[1:]:
        check(result == json.loads(Path(__file__).with_suffix(".json").read_text("utf-8")))
    print(json.dumps(result, indent=2, sort_keys=True))
