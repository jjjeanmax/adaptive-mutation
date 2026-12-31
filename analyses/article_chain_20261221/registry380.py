"""Cross-check published version and attempt metadata, no artifacts or code.

Requires cryptography, Python 3.12+. Metadata equality, no independent
signature verification. All times are source times, not delivery times.
"""
from base64 import b64decode
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.request import build_opener

from cryptography import x509

sys.path.insert(0, str(Path(__file__).resolve().parent))
from external306 import get, NoRedirect, require, only


def npm(path, cap):
    url = "https://registry.npmjs.org/" + path
    try:
        with build_opener(NoRedirect).open(url, timeout=20) as r:
            raw = r.read(cap+1)
            require(len(raw) <= cap)
            return json.loads(raw)
    except HTTPError as exc:
        if exc.code != 404:
            raise
        return None


def field(cert, i):
    oid = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1."+str(i))
    raw = cert.extensions.get_extension_for_oid(oid).value.value
    require(2 < len(raw) < 130 and raw[:2] == bytes([12, len(raw)-2]))
    return raw[2:].decode("ascii")


def asyncapi():
    root = "https://github.com/asyncapi/generator"
    package = "@asyncapi%2fgenerator"
    times = npm(package, 5000000)["time"]
    require(times["3.3.0"] == "2026-06-17T19:12:41.909Z")
    require(times["3.3.1"] == "2026-07-14T07:10:48.853Z")
    proof = "-/npm/v1/attestations/"+package+"@"
    require(npm(proof+"3.3.1", 300000) is None)
    a = only(a for a in npm(proof+"3.3.0", 300000)["attestations"]
             if a["predicateType"] == "https://slsa.dev/provenance/v1")["bundle"]
    stmt = json.loads(b64decode(a["dsseEnvelope"]["payload"]))
    require(only(stmt["subject"])["name"] == "pkg:npm/%40asyncapi/generator@3.3.0")
    require(stmt["predicate"]["runDetails"]["metadata"]["invocationId"] ==
            root+"/actions/runs/27713153814/attempts/1")
    require(int(only(a["verificationMaterial"]["tlogEntries"])["logIndex"]) == 1853985279)
    index = 2167045255  # retrospective link supplied by Datadog, not npm
    rec = only(get("https://rekor.sigstore.dev/api/v1/log/entries?logIndex="+str(index)).values())
    require(int(rec["logIndex"]) == index)
    body = json.loads(b64decode(rec["body"]))
    cert = x509.load_pem_x509_certificate(b64decode(only(body["spec"]["signatures"])["verifier"]))
    require(field(cert, 12) == root and field(cert, 14) == "refs/heads/next")
    require(field(cert, 13) == field(cert, 19) == "3eab3ec9304aa26081358330491d3cfeb55cc245")
    require(field(cert, 18) == root+"/.github/workflows/release-with-changesets.yml@refs/heads/next")
    require(field(cert, 20) == "push" and field(cert, 21) == root+"/actions/runs/29313420558/attempts/1")
    date = datetime.fromtimestamp(int(rec["integratedTime"]), timezone.utc)
    require(date.isoformat() == "2026-07-14T07:10:42+00:00")
    print("AsyncAPI", (datetime.fromisoformat(times["3.3.1"])-date).total_seconds(),
          "s from log inclusion to registry timestamp")


def elementary():
    root = "https://github.com/elementary-data/elementary"
    notice = get("https://api.osv.dev/v1/vulns/MAL-2026-3083")
    require(root+"/actions/runs/24914446630" in {r["url"] for r in notice["references"]})
    require(get("https://pypi.org/pypi/elementary-data/0.23.3/json", True) is None)
    for version, stamp in [("0.23.4", "2026-04-25T11:48:08.709913Z"),
                           ("0.24.0", "2026-05-28T08:13:21.458577Z")]:
        proj = get(f"https://pypi.org/pypi/elementary-data/{version}/json")
        row = only(x for x in proj["urls"] if x["filename"].endswith(".whl"))
        name = f"elementary_data-{version}-py3-none-any.whl"
        require(row["filename"] == name and row["upload_time_iso_8601"] == stamp)
        data = get(f"https://pypi.org/integrity/elementary-data/{version}/{name}/provenance", True)
        if version == "0.23.4":
            require(data is None)
            continue
        bundle = only(data["attestation_bundles"])
        require(bundle["publisher"]["workflow"] == "release.yml")
        a = only(bundle["attestations"])
        subject = only(json.loads(b64decode(a["envelope"]["statement"]))["subject"])
        require(subject["name"] == name and subject["digest"]["sha256"] == row["digests"]["sha256"])
        c = x509.load_der_x509_certificate(b64decode(a["verification_material"]["certificate"]))
        require(field(c, 12) == root and field(c, 14) == "refs/tags/v0.24.0")
        require(field(c, 13) == "fd915bb1fa3a9908f939a59b1b802e2c3a1837d3")
        require(field(c, 21) == root+"/actions/runs/26562839180/attempts/1")
    print("Elementary", "0.23.3 missing in registry, 0.23.4 no proof, 0.24.0 matched")


if __name__ == "__main__":
    asyncapi()
    elementary()
