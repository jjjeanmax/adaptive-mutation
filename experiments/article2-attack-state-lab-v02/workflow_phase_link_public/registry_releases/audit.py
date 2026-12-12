"""Reproduce the external release pairs from registry and incident metadata."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen


PACKAGE = "ua-parser-js"
ADVISORY = "GHSA-pjwm-rvh2-c87w"
REPO_API = "https://api.github.com/repos/faisalman/ua-parser-js/issues/comments/"
SOURCES = {
    "registry": "https://registry.npmjs.org/" + PACKAGE,
    "advisory": "https://api.github.com/advisories/" + ADVISORY,
    "owner_incident": REPO_API + "949742904",
    "owner_recovery": REPO_API + "949795517",
}
HERE = Path(__file__).resolve().parent
VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read_metadata(url):
    request = Request(url, headers={"User-Agent": "Lab02-public-metadata-audit",
                                    "Accept": "application/json"})
    with urlopen(request, timeout=30) as reply:
        data = reply.read(4_000_001)
        check(len(data) <= 4_000_000, "unexpected size of metadata response")
        return json.loads(data)


def owner_annotation(record, comment, marker):
    check(record["id"] == comment and record["author_association"] == "OWNER"
          and record["user"]["login"] == "faisalman", "unverified owner statement")
    check(record["created_at"] == record["updated_at"], "time of annotated text needs re-review")
    text = record["body"].replace("\r", "")
    check(marker in text, "the owner statement needs manual re-review")
    if comment == 949742904:
        # Restrict extraction to the owner's list, ahead of the cited comparison URL.
        subject = text.split(marker, 1)[1].split(")", 1)[0]
    else:
        # The owner confirms the three versions in the preceding quoted suggestion.
        subject = text.split(marker, 1)[0]
    versions = re.findall(r"(?<![\w.])" + VERSION + r"(?![\w.])", subject)
    check(len(versions) == len(set(versions)) == 3, "expected three explicit release versions")
    return set(versions)


def collect(registry, advisory, incident, recovery):
    check(registry["name"] == PACKAGE and advisory["ghsa_id"] == ADVISORY, "wrong case")
    bad = owner_annotation(incident, 949742904, "published some compromised packages (")
    fixes = owner_annotation(recovery, 949795517, "Done. Thanks for the suggestion")
    pairs = []
    for row in advisory["vulnerabilities"]:
        check(row["package"] == {"ecosystem": "npm", "name": PACKAGE}, "unexpected package")
        lo = re.fullmatch(r"=\s*(" + VERSION + ")", row["vulnerable_version_range"])
        check(lo is not None, "incident needs a version-specific attribution")
        pairs.append((lo.group(1), row["first_patched_version"]))
    check(len(pairs) == 3 and {a for a, _ in pairs} == bad and {b for _, b in pairs} == fixes
          and bad.isdisjoint(fixes), "maintainer and advisory do not identify the same releases")
    result = []
    for a, b in sorted(pairs, key=lambda pair: tuple(map(int, pair[0].split(".")))):
        times = [registry["time"][version] for version in (a, b)]
        parsed = [datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times]
        statements = [datetime.fromisoformat(record["created_at"].replace("Z", "+00:00"))
                      for record in (incident, recovery)]
        check(all(t.endswith("Z") and t[:10] == "2021-10-22" for t in times)
              and parsed[0] < statements[0] < parsed[1] < statements[1],
              "publications and retrospective statements out of order")
        result.append({"compromised_release": a, "compromised_published_utc": times[0],
                       "remediation_release": b, "remediation_published_utc": times[1]})
    return {"package": PACKAGE, "incident_groups": 1, "observed_operation": "publish_package_version",
            "reference_join_key": ["npm_package", "version"], "pairs": result,
            "owner_incident_statement_created_utc": incident["created_at"],
            "owner_remediation_confirmation_created_utc": recovery["created_at"],
            "reference_available_at_each_prediction": None,
            "independently_labelled_session_task_phase_intervals": 0}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true", help="compare selected facts with the frozen extract")
    args = cli.parse_args()
    result = collect(*(read_metadata(SOURCES[key]) for key in
                       ("registry", "advisory", "owner_incident", "owner_recovery")))
    if args.verify:
        check(result == json.loads((HERE / "result.json").read_bytes()), "published facts differ")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
