"""Retrospective metadata-only check of Mastra publication outcomes.

Standard library only. No package artifacts, CI logs, source code, issue
bodies, credentials, or filesystem writes. The incident times are transcribed
from issue 18048 (UTC, whole seconds). OpenSSF/OSV independently supplies the
affected versions. Neighbours are mechanically selected, not labelled benign.
A log time is not the time when a defender received its contents.
"""
from base64 import b64decode
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPException
import json
import re
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "mastra-ai/mastra"
SOURCE = "https://github.com/" + REPO
REGISTRY = "https://registry.npmjs.org/"
DEPS = "https://api.deps.dev/v3/systems/npm/packages/%40mastra%2F"
OSV = "https://api.osv.dev/v1/vulns/"
SLSA = "https://slsa.dev/provenance/v1"
PUBLISH = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
CASES = (
    ("core", "1.42.1", "01:15:13", 6011, "1.42.0", "1.43.0"),
    ("memory", "1.20.4", "01:16:15", 6028, "1.20.3", "1.20.5"),
    ("loggers", "1.1.3", "01:18:14", 6072, "1.1.2", "1.2.0"),
    ("deployer", "1.42.1", "01:19:51", 6015, "1.42.0", "1.43.0"),
    ("client-js", "1.24.1", "01:26:24", 6007, "1.24.0", "1.25.0"),
)


class Incomplete(Exception):
    pass


def require(test, label):
    if not test:
        raise Incomplete(label)


def only(items, label):
    items = list(items)
    require(len(items) == 1, label)
    return items[0]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(url, cap=4_000_000):
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with build_opener(NoRedirect()).open(request, timeout=24) as response:
            data = response.read(cap + 1)
        require(len(data) <= cap, "too much metadata")
        return json.loads(data)
    except HTTPError as exc:
        raise Incomplete(f"HTTP {exc.code}: {url}") from None
    except (OSError, HTTPException, UnicodeError, ValueError):
        raise Incomplete(f"metadata unavailable: {url}") from None


def ms(stamp):
    dt = datetime.fromisoformat(stamp)
    require(dt.tzinfo is not None, "UTC offset missing")
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def statement(entry, name, version):
    bundle = entry["bundle"]
    stmt = json.loads(b64decode(bundle["dsseEnvelope"]["payload"], validate=True))
    require(stmt["predicateType"] == entry["predicateType"], "predicate mismatch")
    subject = only(stmt["subject"], "ambiguous subject")
    require(subject["name"] == f"pkg:npm/%40mastra/{name}@{version}", "wrong package")
    digest = subject["digest"]["sha512"]
    require(re.fullmatch("[0-9a-f]{128}", digest), "invalid digest")
    logs = bundle.get("verificationMaterial", {}).get("tlogEntries", [])
    integrated = None
    if logs:
        entry_time = only(logs, "ambiguous log time").get("integratedTime")
        if entry_time is not None:
            integrated = int(entry_time) * 1000
            require(integrated > 0, "missing log time")
    return stmt["predicate"], digest, integrated


def release(name, version, side, registry, indexed, integrity):
    data = get(DEPS + name + "/versions/" + version)
    require(data["versionKey"]["name"] == "@mastra/" + name and
            data["versionKey"]["version"] == version, "wrong release")
    require(data["publishedAt"] == indexed, "inconsistent registry time in index")
    proof = only(data["slsaProvenances"], "missing or ambiguous provenance")
    require(proof["verified"] is True and proof["sourceRepository"] == SOURCE,
            "no verified association in deps.dev")
    require(re.fullmatch("[0-9a-f]{40}", proof["commit"]), "missing commit")
    url = REGISTRY + f"-/npm/v1/attestations/@mastra%2f{name}@{version}"
    require(proof["url"].lower() == url.lower(), "unexpected attestation address")
    entries = get(url)["attestations"]
    slsa = only((e for e in entries if e["predicateType"] == SLSA), "missing SLSA")
    pred, first_digest, t_first = statement(slsa, name, version)
    require(t_first is not None, "missing SLSA log time")
    require(integrity.startswith("sha512-") and
            b64decode(integrity[7:], validate=True).hex() == first_digest,
            "npm registry subject digest differs")
    run = pred["runDetails"]["metadata"]["invocationId"]
    match = re.fullmatch(re.escape(SOURCE) + r"/actions/runs/([1-9]\d*)/attempts/([1-9]\d*)", run)
    require(match, "unexpected invocation")
    publication = [e for e in entries if e["predicateType"] == PUBLISH]
    t_second = None
    if publication:
        _, other_digest, t_second = statement(only(publication, "publish duplicates"), name, version)
        require(first_digest == other_digest, "different subject digests")
    registered = ms(registry)
    return dict(name=name, version=version, side=side, registered_utc=registry,
                npm_minus_deps_ms=registered - ms(indexed),
                npm_minus_provenance_ms=registered - t_first,
                publish_proof_checked=bool(publication),
                publish_minus_provenance_ms=None if t_second is None else t_second - t_first,
                publish_minus_npm_ms=None if t_second is None else t_second - registered,
                run_id=int(match[1]), attempt=int(match[2]), commit=proof["commit"])


def inspect_package(case):
    name, version, clock, mid, prior, following = case
    reference = "2026-06-17T" + clock + "Z"
    ident = f"MAL-2026-{mid}"
    incident = get(OSV + ident)
    require(incident["id"] == ident, "unexpected notice")
    record = only((a for a in incident["affected"]
                   if a["package"]["name"] == "@mastra/" + name
                   and a["package"]["ecosystem"].lower() == "npm"), "OSV package mismatch")
    require(version in record["versions"], "version is absent from OSV")
    versions = get(DEPS + name)["versions"]
    labels = [(ms(v["publishedAt"]), v["versionKey"]["version"], v["publishedAt"])
              for v in versions if v.get("publishedAt") and "-" not in v["versionKey"]["version"]]
    require(len({v for _, v, _ in labels}) == len(labels), "duplicate version")
    r = ms(reference)
    require(not any(t == r and v != version for t, v, _ in labels), "ambiguous time")
    before = max(t for t, v, _ in labels if t < r and v != version)
    after = min(t for t, v, _ in labels if t > r and v != version)
    winners = [only(((v, stamp) for t, v, stamp in labels if t == moment and v != version),
                    "ambiguous neighbour") for moment in (before, after)]
    require([v for v, _ in winners] == [prior, following], "neighbour changed")
    registry = get(REGISTRY + "@mastra%2f" + name, cap=64_000_000)
    times = registry["time"]
    stable = {v:ms(t) for v, t in times.items() if re.fullmatch(r"\d+\.\d+\.\d+", v)
              and v != version}
    require(max((t, v) for v, t in stable.items() if t < r)[1] == prior and
            min((t, v) for v, t in stable.items() if t > r)[1] == following, "npm disagreement")
    releases = [release(name, v, side, times[v], stamp, registry["versions"][v]["dist"]["integrity"])
                for side, (v, stamp) in zip(("before", "after"), winners, strict=True)]
    require(version in times, "missing registry timestamp for reported version")
    registered = ms(times[version])
    require(abs(registered - r) < 1000, "source times disagree by at least a second")
    return dict(name=name, version=version, report_utc=reference, osv=ident,
                registered_utc=times[version], npm_minus_report_ms=registered-r,
                notice_utc=incident["published"],
                notice_delay_ms=ms(incident["published"])-registered,
                incident_version_in_index=any(v == version for _, v, _ in labels),
                incident_version_in_npm=version in registry["versions"]), releases


def jobs(key):
    run, attempt = key
    url = f"https://api.github.com/repos/{REPO}/actions/runs/{run}/attempts/{attempt}/jobs"
    data = get(url)
    rows = data["jobs"]
    require(data["total_count"] == len(rows), "jobs incomplete")
    require(all(j["run_id"] == run and j["run_attempt"] == attempt for j in rows),
            "different run or attempt")
    return rows


def checks(rows):
    results = {}
    for kind, field, sign in (("provenance", "npm_minus_provenance_ms", 1),
                              ("publish", "publish_minus_npm_ms", -1)):
        times = [sign * row[field] for row in rows if row[field] is not None]
        results[kind] = dict(denominator=len(rows), known=len(times),
                             missing=len(rows)-len(times),
                             timing=[dict(delay_s=d, margin_s=m,
                                          earlier=sum(x > (d+m)*1000 for x in times))
                                     for m in (0, 1) for d in (0, 1, 2, 5, 10)])
    return results


def main():
    with ThreadPoolExecutor(max_workers=4) as pool:
        selected = list(pool.map(inspect_package, CASES))
    cases = [case for case, _ in selected]
    neighbours = [row for _, pair in selected for row in pair]
    keys = sorted(set((r["run_id"], r["attempt"]) for r in neighbours))
    require(len(keys) == 7 and len(neighbours) == 10, "comparison sample changed")
    by_attempt = {key: jobs(key) for key in keys}
    conclusions = {}
    for row in neighbours:
        when = ms(row["registered_utc"])
        key = (row["run_id"], row["attempt"])
        attempts = by_attempt[key]
        active = [j for j in attempts if j["started_at"] and j["completed_at"]
                  and ms(j["started_at"]) <= when < ms(j["completed_at"])]
        job = only((j for j in active if j["head_sha"] == row["commit"]),
                   "missing or ambiguous job linked to attempt")
        require(job["name"] == "stable", "job label differs")
        conclusions[job["id"]] = job["conclusion"]
        row.update(job_id=job["id"], candidates_in_attempt=len(active),
                   job_outcome=job["conclusion"], since_job_start_ms=when-ms(job["started_at"]),
                   until_job_end_ms=ms(job["completed_at"])-when)
    require(len(conclusions) == len(keys), "different count of matching jobs")
    return dict(status="metadata_only", incident=cases, neighbours=neighbours,
                publication_count_by_job_outcome=dict(Counter(r["job_outcome"] for r in neighbours)),
                unique_jobs_by_outcome=dict(Counter(conclusions.values())),
                notice_after_registry=sum(r["notice_delay_ms"] > 0 for r in cases),
                observed=checks(neighbours))


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True, indent=1))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, Incomplete) as e:
        error = str(e) if isinstance(e, Incomplete) else type(e).__name__
        print(json.dumps(dict(status="incomplete", reason=error), sort_keys=True))
        raise SystemExit(1)
