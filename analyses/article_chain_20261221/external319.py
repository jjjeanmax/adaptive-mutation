"""Audit public release metadata, never fetching packages. Companion to EXTERNAL319."""

import json
import urllib.request
import xmlrpc.client
from collections import Counter, defaultdict
from datetime import datetime


# The first two versions are controls designated using the vendor reports.
# The remaining two must agree with the corresponding separate PYSEC record.
CASES = {
    "litellm": ("PYSEC-2026-2", ("1.82.5", "1.82.6", "1.82.7", "1.82.8")),
    "telnyx": ("PYSEC-2026-3", ("4.86.1", "4.87.0", "4.87.1", "4.87.2")),
}
WINDOWS = (35_330_000, 35_427_000, 35_495_000)


def collect():
    rows = defaultdict(list)
    with xmlrpc.client.ServerProxy("https://pypi.org/pypi") as server:
        for start in WINDOWS:
            data = server.changelog_since_serial(start)
            if not data or len(data) > 50_000 or data[0][-1] <= start:
                raise ValueError("Check PyPI pagination")
            for name, version, time, action, serial in data:
                if name in CASES and version in (None, *CASES[name][1]):
                    rows[name, version].append((serial, time, action))
    return rows


def sign(events):
    """Return a prefix ending with the second uploaded file, plus its bounds."""
    events = sorted(events)
    actions = [item[2] for item in events[:3]]
    if not (len(actions) == 3 and actions[0] == "new release"
            and actions[1].startswith("add py3 file ")
            and actions[2].startswith("add source file ")):
        raise ValueError("Unexpected prefix")
    start = events[0][1]
    return ("new", "py3", "source"), tuple(t - start for _, t, _ in events[:3]), start


def when(events, expected):
    (timestamp,) = [t for _, t, action in events if action == expected]
    return timestamp


def audit(rows):
    basic, timed = defaultdict(Counter), defaultdict(Counter)
    for name, (identifier, versions) in CASES.items():
        with urllib.request.urlopen("https://api.osv.dev/v1/vulns/" + identifier,
                                    timeout=20) as response:
            advisory = json.load(response)
        affected = {v for a in advisory["affected"] if a["package"]["name"] == name
                    and a["package"]["ecosystem"] == "PyPI" for v in a["versions"]}
        if affected != set(versions[2:]):
            raise ValueError("Recheck labels against vendor")
        published = int(datetime.fromisoformat(advisory["published"].replace("Z", "+00:00")).timestamp())
        quarantine = when(rows[name, None], "project quarantined")
        clearance = when(rows[name, None], "project quarantine cleared")
        print(name, "published minus quarantine (s)", published - quarantine)
        for version in versions:
            observation = rows[name, version]
            actions, relative, start = sign(observation)
            label = version in affected
            basic[name, actions][label] += 1
            timed[name, actions, relative][label] += 1
            print(version, "event offsets (s)", relative)
            if label:
                deletion = when(observation, "remove release")
                print("  quarantine minus start, deletion minus clearance,"
                      " publication minus deletion (s):",
                      quarantine - start, deletion - clearance, published - deletion)
    for title, groups in (("actions", basic), ("actions and offsets", timed)):
        print(title, "best in-sample count", sum(max(c.values()) for c in groups.values()),
              "of", sum(sum(c.values()) for c in groups.values()))


if __name__ == "__main__":
    audit(collect())
