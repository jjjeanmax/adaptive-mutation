"""Reconcile public release metadata and replay provenance without access to release verdicts."""

import argparse
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from workflow_phase_link_public.registry_releases.tanstack_case.audit import fetch, require, time
from workflow_phase_link_public.registry_releases.tanstack_case.observer_control import pin
from workflow_phase_review.task_replay import replay


HERE = Path(__file__).resolve().parent
GH = "https://api.github.com/repos/ultralytics/ultralytics"
REPO = "https://github.com/ultralytics/ultralytics"
REKOR = "https://rekor.sigstore.dev/api/v1/log"
# SHA-256 of the DER-encoded Rekor public key in the official Sigstore trusted root.
LOG_KEY_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"
CASES = {"8.3.41": 153415340, "8.3.42": 153589716, "8.3.43": 153659449, "8.3.47": 153956221}
# Individually reviewed outcome statements in the issue, read only by the scoring side.
COMMENTS = {
    "8.3.41": (2520462686, "affected 8.3.41 and 8.3.42", "affected"),
    "8.3.42": (2520462686, "affected 8.3.41 and 8.3.42", "affected"),
    "8.3.43": (2521480630, "should be resolved now in `ultralytics>=8.3.43`", "reported_remediation"),
    "8.3.47": (2525468276, "8.3.47 was released manually", "reported_remediation"),
}
PROVENANCE = "task_provenance_recorded"


def github(resource):
    url = GH + resource
    token = os.environ.get("GH_TOKEN")
    if token:
        request = Request(url, headers={"Authorization": "Bearer " + token,
                                        "User-Agent": "public-release-metadata-audit"})
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    return fetch(url)


def openssl():
    binary = shutil.which("openssl")
    if binary:
        return binary
    git = shutil.which("git")
    if git:
        bundled = Path(git).parent.parent / "usr" / "bin" / "openssl.exe"
        if bundled.is_file():
            return str(bundled)
    raise RuntimeError("The live verification requires OpenSSL on PATH or the Git for Windows build.")


def fulcio_field(lines, number):
    """Extract the short DER UTF8String from exactly one Fulcio X.509 extension."""
    oid = "1.3.6.1.4.1.57264.1." + str(number)
    values = [lines[i + 1] for i, line in enumerate(lines[:-1]) if line.rsplit(":", 1)[-1] == oid]
    require(len(values) == 1 and "[HEX DUMP]:" in values[0], "missing or ambiguous Fulcio field")
    der = bytes.fromhex(values[0].rsplit(":", 1)[-1])
    require(len(der) >= 2 and der[0] == 12 and der[1] < 128 and der[1] == len(der) - 2,
            "expected one short UTF8String in this certificate")
    return der[2:].decode("utf-8")


def read_release(version, index, tool, folder):
    response = fetch(f"{REKOR}/entries?logIndex={index}")
    require(len(response) == 1, "expected one transparency entry")
    entry = next(iter(response.values()))
    require(entry["logIndex"] == index and entry["logID"] == LOG_KEY_ID, "wrong entry or log key")
    signed = {k: entry[k] for k in ("body", "integratedTime", "logID", "logIndex")}
    message = json.dumps(signed, separators=(",", ":"), sort_keys=True).encode()
    signature = folder / "signature.bin"
    signature.write_bytes(base64.b64decode(entry["verification"]["signedEntryTimestamp"], validate=True))
    subprocess.run([tool, "dgst", "-sha256", "-verify", str(folder / "log.pem"), "-signature", str(signature)],
                   input=message, check=True, stdout=subprocess.PIPE)
    body = base64.b64decode(entry["body"], validate=True)
    envelope = json.loads(body)
    require(envelope["kind"] == "dsse" and len(envelope["spec"]["signatures"]) == 1, "unexpected DSSE entry")
    certificate = base64.b64decode(envelope["spec"]["signatures"][0]["verifier"], validate=True)
    lines = subprocess.check_output([tool, "asn1parse", "-inform", "PEM"], input=certificate).decode().splitlines()
    workflow, ref = fulcio_field(lines, 9).split("@")
    require(fulcio_field(lines, 12) == REPO and workflow == REPO + "/.github/workflows/publish.yml"
            and ref.startswith("refs/heads/"), "unrecognized source or workflow")
    invocation = fulcio_field(lines, 21)
    require(re.fullmatch(re.escape(REPO) + r"/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*", invocation),
            "unexpected workflow invocation")
    commit_sha = fulcio_field(lines, 13)
    require(re.fullmatch(r"[a-f0-9]{40}", commit_sha), "bad commit identifier")
    commit = github("/git/commits/" + commit_sha)
    require(commit["sha"] == commit_sha, "source commit mismatch")
    registry = fetch(f"https://pypi.org/pypi/ultralytics/{version}/json", allow_404=True)
    wheel_sha = None
    if registry is None:
        require(f"`ultralytics {version}`" in commit["message"].splitlines()[0], "missing version cross-reference")
    else:
        filename = f"ultralytics-{version}-py3-none-any.whl"
        file, = (r for r in registry["urls"] if r["filename"] == filename)
        wheel_sha = file["digests"]["sha256"]
        provenance = fetch(f"https://pypi.org/integrity/ultralytics/{version}/{filename}/provenance")
        bundle, = provenance["attestation_bundles"]
        attestation, = bundle["attestations"]
        tlog, = attestation["verification_material"]["transparency_entries"]
        require(tlog["canonicalizedBody"] == entry["body"] and int(tlog["logIndex"]) == index,
                "PyPI and Rekor reference different entries")
        payload = base64.b64decode(attestation["envelope"]["statement"], validate=True)
        require(envelope["spec"]["payloadHash"] == {"algorithm": "sha256", "value": sha256(payload).hexdigest()},
                "PyPI statement hash mismatch")
        statement = json.loads(payload)
        require(statement["predicateType"] == "https://docs.pypi.org/attestations/publish/v1" and
                statement["subject"] == [{"name": filename, "digest": {"sha256": wheel_sha}}],
                "PyPI statement does not identify this wheel")
    return {"version": version, "rekor_index": index, "rekor_body_sha256": sha256(body).hexdigest(),
            "integrated_unix_s": entry["integratedTime"], "invocation": invocation,
            "workflow_ref": ref, "source_commit": commit_sha, "pypi_wheel_sha256": wheel_sha}


def refresh():
    tool = openssl()
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        with urlopen(REKOR + "/publicKey", timeout=30) as response:
            pem = response.read()
        der = base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
        require(sha256(der).hexdigest() == LOG_KEY_ID, "log public key mismatch")
        (folder / "log.pem").write_bytes(pem)
        releases = [read_release(v, i, tool, folder) for v, i in CASES.items()]
    labels = {}
    comments = {}
    for row in releases:
        version = row["version"]
        comment_id, phrase, label = COMMENTS[version]
        if comment_id not in comments:
            comments[comment_id] = github(f"/issues/comments/{comment_id}")
        comment = comments[comment_id]
        require(comment["id"] == comment_id and comment["issue_url"] == GH + "/issues/18027"
                and comment["user"]["login"] == "glenn-jocher" and comment["author_association"] == "MEMBER"
                and phrase in comment["body"], "maintainer statement changed")
        require(time(comment["created_at"]).timestamp() > row["integrated_unix_s"], "reference chronology changed")
        labels[version] = {"release_outcome": label, "comment_id": comment_id,
                           "reference_updated_at": comment["updated_at"]}
    return {"releases": releases, "retrospective_reference": labels}


def replay_releases(releases):
    """One logical pre/post receipt pair per invocation. No physical time or outcome is an input."""
    roster, receipts = [], {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        for release in releases:
            invocation = release["invocation"]
            _, run_id, _, attempt = invocation.rsplit("/", 3)
            binding = ["ultralytics/ultralytics", run_id, attempt, "publish.yml", "replay-logical-order"]
            owner = {"binding": binding, "task_id": "release-attestation"}
            roster.append({**owner, "origin_ns": 0, "period_ns": 1, "tick_count": 2})
            evidence_id = "rekor-" + str(release["rekor_index"])
            body = {**owner, "source_id": "rekor", "asof_ns": 1, "kind": PROVENANCE}
            receipt = {**owner, "profile": "Lab02-task-observation-receipt/1", "source_id": "rekor",
                       "available_ns": 1, "evidence_id": evidence_id,
                       "observation_sha256": pin(folder / (evidence_id + ".json"), body)}
            receipts[evidence_id] = {"source_id": "rekor", "file": evidence_id + ".receipt",
                                     "observation_file": evidence_id + ".json",
                                     "sha256": pin(folder / (evidence_id + ".receipt"), receipt)}
        manifest = {"profile": "Lab02-task-observer-input/2", "roster_sha256": pin(folder / "roster.json", roster),
                    "sources": {"rekor": {"kinds": [PROVENANCE], "max_age_ns": 3}}, "online_evidence": receipts}
        predictions = list(replay(folder, pin(folder / "observations.json", manifest)))
    rows = {(p["binding"][1], p["binding"][2], p["tick_ns"]): p for p in predictions}
    for release in releases:
        _, run, _, attempt = release["invocation"].rsplit("/", 3)
        evidence = "rekor-" + str(release["rekor_index"])
        require(rows[run, attempt, 1]["evidence_ids"] == [] and rows[run, attempt, 2]["evidence_ids"] == [evidence],
                "unexpected receipt binding or causal ordering")
    return predictions


def analyze(data):
    releases = data["releases"]
    require({r["version"]: r["rekor_index"] for r in releases} == CASES and len(releases) == len(CASES)
            and len({r["invocation"] for r in releases}) == len(releases), "release cohort changed")
    labels = data["retrospective_reference"]
    predictions = replay_releases(releases)
    post = [p for p in predictions if p["tick_ns"] == 2]
    return {"release_attempts": len(releases), "post_receipt_answers": len(post),
            "post_receipt_all_six": sum(p["phases"] == ["q0", "q1", "q2", "q3", "q4", "q5"] for p in post),
            "post_receipt_singletons": sum(len(p["phases"]) == 1 for p in post),
            "affected_releases_marked_routine_by_provenance_only_baseline": sum(
                labels[r["version"]]["release_outcome"] == "affected" for r in releases),
            "owner_reported_remediation_releases": sum(
                labels[r["version"]]["release_outcome"] == "reported_remediation" for r in releases),
            "known_task_phase_intervals": 0, "phase_accuracy": None, "historical_delivery_latency": None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="recheck fixed public metadata against its sources")
    parser.add_argument("--check", action="store_true", help="compare evidence and metrics with the committed record")
    args = parser.parse_args()
    stored = HERE / "result.json"
    data = refresh() if args.refresh else json.loads(stored.read_bytes())["evidence"]
    result = {"evidence": data, "summary": analyze(data)}
    if args.check:
        require(result == json.loads(stored.read_bytes()), "release evidence or replay outcome changed")
    print(json.dumps(result["summary"] if args.check else result, indent=2))
