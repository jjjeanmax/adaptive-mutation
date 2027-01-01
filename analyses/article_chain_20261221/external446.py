"""SubQuery, 446. Compare public event metadata. Never fetch package contents."""
from base64 import b64decode
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

GITHUB = "https://api.github.com/repos/subquery/subql/"
NPM = "https://registry.npmjs.org/"
REF = "refs/heads/chore/ci-audit-55"
PACKAGE = "@subql/common"
RELEASE, PROBE, INCIDENT = "5.8.2", "5.8.3-onf-rt1", "5.8.3"
SQL = """SELECT id,event_type,created_at,ref_type,ref,number,actor_login=first_value(actor_login) OVER(ORDER BY created_at,id) as same_actor FROM github_events WHERE created_at>='2026-10-05 11:00:00' AND created_at<'2026-10-05 12:16:00' AND repo_name='subquery/subql' AND (ref IN ('chore/ci-audit-55','refs/heads/chore/ci-audit-55') OR number=3047) ORDER BY created_at,id FORMAT JSONEachRow"""


def check(value, label):
    if not value:
        raise ValueError(label)


def fetch(url, missing=False):
    request = Request(url, headers={"User-Agent": "Lab02-public-metadata-review"})
    try:
        with urlopen(request, timeout=16) as response:
            check(response.status == 200 and response.url.startswith("https://"), "HTTP")
            result = response.read(2_000_001)
            check(len(result) <= 2_000_000, "metadata size")
            return result
    except HTTPError as exc:
        if missing and exc.code == 404:
            return None
        raise


def get(url):
    return json.loads(fetch(url))


def ts(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def ms(after, before):
    return round((after - before).total_seconds() * 1000)


def one(items):
    item, = items
    return item


def compare_log(bundle, index):
    # Compare public ledger fields, without claiming signature validation.
    raw = b64decode(bundle["dsseEnvelope"]["payload"], validate=True)
    entry = one(bundle["verificationMaterial"]["tlogEntries"])
    independent = one(get("https://rekor.sigstore.dev/api/v1/log/entries?logIndex=" +
                          str(index)).values())
    check(int(entry["logIndex"]) == independent["logIndex"] == index, "index")
    check(int(entry["integratedTime"]) == independent["integratedTime"], "time")
    check(entry["canonicalizedBody"] == independent["body"], "body")
    digest = json.loads(b64decode(independent["body"]))["spec"]["payloadHash"]
    check(digest == {"algorithm": "sha256", "value": sha256(raw).hexdigest()}, "payload")
    return json.loads(raw), datetime.fromtimestamp(independent["integratedTime"], timezone.utc)


def compare():
    data = get(NPM + "@subql%2fcommon")
    check(data["name"] == PACKAGE, "registry")
    stable, canary, final = [ts(data["time"][v]) for v in (RELEASE, PROBE, INCIDENT)]
    versions = data["versions"]
    check(INCIDENT not in versions, "check whether removed record reappeared")
    publishers = [versions[v]["_npmUser"]["trustedPublisher"] for v in (RELEASE, PROBE)]
    check(all(p["id"] == "github" for p in publishers) and len({
        p["oidcConfigId"].removeprefix("oidc:") for p in publishers}) == 1, "configuration")
    released = get(GITHUB + "releases/tags/common/" + RELEASE)
    sha = versions[RELEASE]["gitHead"]
    check(sha == released["target_commitish"], "control commit")
    pr = one(get(GITHUB + "commits/" + sha + "/pulls"))
    check(pr["number"] == 2973 and pr["merge_commit_sha"] == sha and
          pr["base"]["ref"] == "main", "control merge")
    approval = ts(pr["merged_at"])

    rows = get(GITHUB + "activity?ref=" + REF + "&per_page=100")
    branch = sorted((r for r in rows if r["timestamp"].startswith("2026-10-05")),
                    key=lambda r: r["timestamp"])
    check(len(branch) == len({r["id"] for r in branch}) == 6, "branch events")
    check({r["ref"] for r in branch} == {REF} and
          len({r["actor"]["id"] for r in branch}) == 1, "same account and branch")
    check([r["activity_type"] for r in branch] ==
          ["branch_creation", "push", "branch_deletion"] * 2, "order")
    check(branch[0]["after"] == branch[3]["after"] != "0"*40, "parent")
    windows = []
    for i, prefix, stamp, suite_id in ((0, "34128fd8cdc9", canary, 101033755595),
                                       (3, "506863d6fb82", final, 101042381881)):
        start, update, end = branch[i:i+3]
        check(start["before"] == end["after"] == "0"*40, "lifetime")
        check(start["after"] == update["before"] and update["after"] == end["before"]
              and end["before"].startswith(prefix), "revision")
        commit = end["before"]
        check(not get(GITHUB + "commits/" + commit + "/pulls"), "check new PR associations")
        suite = get(GITHUB + "check-suites/" + str(suite_id))
        check(suite["head_sha"] == commit and suite["head_branch"] == REF[11:] and
              suite["app"]["slug"] == "github-pages" and
              suite["latest_check_runs_count"] == 0, "suite is not a publish job")
        windows.append({
            "lifetime_ms": ms(ts(end["timestamp"]), ts(start["timestamp"])),
            "push_to_npm_ms": ms(stamp, ts(update["timestamp"])),
            "deletion_to_npm_ms": ms(stamp, ts(end["timestamp"])),
            "pages_suite_to_npm_ms": ms(stamp, ts(suite["created_at"])),
        })

    # A missing event cannot be repaired using a later state in a live estimate.
    snapshot = fetch("https://play.clickhouse.com/?user=play&query=" + quote(SQL))
    events = [json.loads(row) for row in snapshot.splitlines()]
    check([int(e["id"]) for e in events] == [23054312837, 23054315662, 23056474826,
                                             23077992642, 23056593568, 16448521209],
          "inspect changes to historical coverage")
    check([e["event_type"] for e in events] == ["CreateEvent", "PushEvent"]*2 +
          ["DeleteEvent", "IssuesEvent"], "events")
    check(all(e["same_actor"] == 1 for e in events[:5]), "event actor")
    offsets = [ms(ts(e["created_at"]), ts(branch[i]["timestamp"]))
               for i, e in zip((0, 1, 3, 4, 5), events[:5], strict=True)]

    base = NPM + "-/npm/v1/attestations/" + PACKAGE + "@"
    attestations = get(base + PROBE)["attestations"]
    stamps = {}
    for kind, index in (("https://slsa.dev/provenance/v1", 3087098452),
                        ("https://github.com/npm/attestation/tree/main/specs/publish/v0.1",
                         3087115264)):
        att = one(a for a in attestations if a["predicateType"] == kind)
        body, stamps[index] = compare_log(att["bundle"], index)
        subject = one(body["subject"])
        check(subject["name"] == "pkg:npm/%40subql/common@" + PROBE, "subject")
        digest = versions[PROBE]["dist"]["integrity"]
        check(digest.startswith("sha512-") and b64decode(digest[7:]).hex() ==
              subject["digest"]["sha512"], "registry metadata")
        if index == 3087098452:
            claim = body["predicate"]
            build = claim["buildDefinition"]
            check(build["externalParameters"]["workflow"]["ref"] == REF, "source ref")
            check(one(build["resolvedDependencies"])["digest"]["gitCommit"] ==
                  branch[1]["after"], "declared source commit")
            check(claim["runDetails"]["metadata"]["invocationId"] ==
                  "https://github.com/subquery/subql/actions/runs/37302582874/attempts/1",
                  "invocation")
    check(fetch(base + INCIDENT, missing=True) is None, "check new final attestation")
    check(fetch(GITHUB + "actions/runs/37302582874", missing=True) is None, "check run")
    bulletin = get("https://api.osv.dev/v1/vulns/MAL-2026-17571")
    affected = one(v for v in bulletin["affected"] if v["package"]["name"] == PACKAGE)
    check(affected["versions"] == [INCIDENT], "OSV affected versions")
    issue = get(GITHUB + "issues/3047")
    check(PACKAGE + "@" + INCIDENT in issue["title"], "reported version")
    report = ts(issue["created_at"])
    check(approval < stable < ts(released["published_at"]) < canary < final <
          report < ts(bulletin["published"]), "ordering")
    return {
        "reference": {"merge_to_npm_ms": ms(stable, approval),
                      "npm_to_release_notice_ms": ms(ts(released["published_at"]), stable),
                      "same_publisher_configuration_as_canary": True},
        "branch_activity_rows": len(branch),
        "branch_events_in_mirror": len(offsets),
        "event_offsets_ms": offsets,
        "probe": windows[0],
        "incident": windows[1],
        "probe_provenance_log_to_npm_ms": ms(canary, stamps[3087098452]),
        "probe_npm_to_publish_log_ms": ms(stamps[3087115264], canary),
        "probe_npm_to_incident_npm_ms": ms(final, canary),
        "incident_npm_to_issue_ms": ms(report, final),
        "incident_npm_to_advisory_ms": ms(ts(bulletin["published"]), final),
        "issue_to_event_ms": ms(ts(events[-1]["created_at"]), report),
        "incident_npm_minus_deletion_in_mirror_ms": ms(final, ts(events[4]["created_at"])),
    }


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--verify"]):
        raise SystemExit("use --verify to compare against the recorded aggregates")
    result = compare()
    if sys.argv[1:]:
        expected = Path(__file__).with_suffix(".json").read_text(encoding="utf-8")
        check(result == json.loads(expected), "aggregates changed")
    print(json.dumps(result, indent=2, sort_keys=True))
