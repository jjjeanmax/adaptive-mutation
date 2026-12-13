"""Reconcile public release receipts, GitHub attempt/job intervals and owner evidence."""

import argparse
import base64
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


PACKAGE = "@tanstack/history"
REGISTRY = "https://registry.npmjs.org"
GH = "https://api.github.com/repos/TanStack/router"
ADVISORY = "https://api.github.com/advisories/GHSA-g7cv-rxg3-hmpx"
REPORT = "https://tanstack.com/blog/npm-supply-chain-compromise-postmortem"
# Manually transcribed incident attribution from the project owner's chronology.
REPORTED = {"1.161.9": (25613093674, 4), "1.161.12": (25691781302, 1)}
RESULT = Path(__file__).with_name("result.json")


def fetch(url, allow_404=False):
    request = Request(url, headers={"User-Agent": "dissertation-release-metadata-audit/1"})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        if allow_404 and error.code == 404:
            return None
        raise


def time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def reference_attempt(version, integrity, statements):
    digest_type, encoded = integrity.split("-", 1)
    require(digest_type == "sha512", "Expected SHA-512 registry integrity")
    digest = base64.b64decode(encoded, validate=True).hex()
    matches = []
    for item in statements["attestations"]:
        if item["predicateType"] != "https://slsa.dev/provenance/v1":
            continue
        payload = item["bundle"]["dsseEnvelope"]["payload"]
        record = json.loads(base64.b64decode(payload, validate=True))
        require(record["predicateType"] == item["predicateType"], "Predicate mismatch")
        require(record["subject"] == [{"name": "pkg:npm/%40tanstack/history@" + version,
                                       "digest": {"sha512": digest}}], "Subject mismatch")
        invocation = record["predicate"]["runDetails"]["metadata"]["invocationId"]
        match = re.fullmatch(r"https://github\.com/TanStack/router/actions/runs/(\d+)/attempts/(\d+)", invocation)
        require(match is not None, "Unexpected attestation invocation")
        matches.append(tuple(map(int, match.groups())))
    require(len(matches) == 1, "Expected exactly one matching provenance statement")
    return matches[0], digest


def release(version, registry):
    att_url = f"{REGISTRY}/-/npm/v1/attestations/@tanstack%2fhistory@{version}"
    statements = fetch(att_url, allow_404=True)
    if version in REPORTED:
        require(statements is None, "Historical attestation availability changed")
        (run_id, number), digest = REPORTED[version], None
        binding = "owner_postmortem"
    else:
        dist = registry["versions"][version]["dist"]
        (run_id, number), digest = reference_attempt(version, dist["integrity"], statements)
        binding = "registry_slsa_invocation"
    base = f"{GH}/actions/runs/{run_id}/attempts/{number}"
    run = fetch(base)
    jobs = fetch(base + "/jobs")
    require(run["id"] == run_id and run["run_attempt"] == number, "Attempt mismatch")
    require(run["repository"]["full_name"] == "TanStack/router", "Repository mismatch")
    require(jobs["total_count"] == len(jobs["jobs"]) == 1, "Job interval selection changed")
    job = jobs["jobs"][0]
    require(job["run_id"] == run_id and job["name"] == "Release", "Expected release job")
    return {
        "version": version, "received_at": registry["time"][version],
        "observation": "npm version publication", "binding_source": binding,
        "reference": "owner_confirmed_affected_release" if version in REPORTED else "retained_provenanced_release",
        "registry_attestation_http_status": 404 if statements is None else 200,
        "matched_subject_sha512": digest, "attestation_endpoint": att_url,
        "attempt": {
            "run_id": run_id, "number": number, "started_at": run["run_started_at"],
            "workflow_id": run["workflow_id"], "workflow_path": run["path"], "event": run["event"],
            "job_id": job["id"], "job_name": job["name"], "job_started_at": job["started_at"],
            "job_completed_at": job["completed_at"], "returned_step_count": len(job["steps"]),
            "run_conclusion_retrospective": run["conclusion"], "attempt_api": base,
        },
    }


def evaluate(rows):
    # A GitHub timestamp has whole-second precision. Require the candidate list to be
    # invariant under a one-second expansion and contraction of all interval bounds.
    for row in rows:
        received = time(row["received_at"])
        for field, name in (("started_at", "attempts"), ("job_started_at", "jobs")):
            definitely_active, possibly_active = [], []
            for candidate in rows:
                task = candidate["attempt"]
                start = time(task[field])
                stop = time(task["job_completed_at"])  # End of the sole job, not run.updated_at
                uncertainty = timedelta(seconds=1)
                if start + uncertainty <= received < stop - uncertainty:
                    definitely_active.append(task["job_id"])
                if start - uncertainty <= received < stop + uncertainty:
                    possibly_active.append(task["job_id"])
            require(definitely_active == possibly_active, "Timestamp resolution affects candidate count")
            row["overlapping_" + name + "_by_job_id"] = definitely_active
        row["bound_job_overlaps_receipt"] = row["attempt"]["job_id"] in row["overlapping_jobs_by_job_id"]
    return {
        "registry_receipts": len(rows),
        "owner_confirmed_affected_releases": sum(r["version"] in REPORTED for r in rows),
        "retained_provenanced_controls": sum(r["version"] not in REPORTED for r in rows),
        "single_compatible_attempt_agrees_with_reference": sum(
            r["overlapping_attempts_by_job_id"] == [r["attempt"]["job_id"]] for r in rows),
        "single_compatible_job_agrees_with_reference": sum(
            r["overlapping_jobs_by_job_id"] == [r["attempt"]["job_id"]] for r in rows),
        "independently_labeled_q_intervals": 0,
    }


def collect():
    registry = fetch(REGISTRY + "/@tanstack%2fhistory")
    advisory = fetch(ADVISORY)
    affected = [v["vulnerable_version_range"] for v in advisory["vulnerabilities"]
                if v["package"]["name"] == PACKAGE and v["package"]["ecosystem"].lower() == "npm"]
    require(sorted(affected) == sorted("= " + v for v in REPORTED), "Owner advisory changed")
    first, last = sorted(time(registry["time"][v]) for v in REPORTED)
    retained = [(time(registry["time"][v]), v) for v in registry["versions"] if v not in REPORTED]
    before = max(pair for pair in retained if pair[0] < first)[1]
    after = min(pair for pair in retained if pair[0] > last)[1]
    versions = sorted([before, *REPORTED, after], key=lambda v: time(registry["time"][v]))
    with ThreadPoolExecutor(max_workers=4) as executor:
        rows = list(executor.map(lambda version: release(version, registry), versions))
    require(len({r["attempt"]["job_id"] for r in rows}) == len(rows), "Job references are not distinct")
    return {"package": PACKAGE, "owner_postmortem": REPORT, "advisory_api": ADVISORY,
            "summary": evaluate(rows), "releases": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare selected live metadata to result.json")
    args = parser.parse_args()
    result = collect()
    if args.check:
        if json.loads(RESULT.read_text(encoding="utf-8")) != result:
            sys.exit("Public evidence differs from the frozen observation")
        print(json.dumps(result["summary"]))
    else:
        print(json.dumps(result, indent=2))
