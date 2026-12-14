"""Recount the eight published MOLE outcome Parquets, without replaying activity.

Requires duckdb==1.5.3. Reads public metadata, downloads only missing label files,
verifies publisher LFS SHA-256, parses every label row, compares the prior audit,
and writes an account-day-hashed endpoint CSV plus a provenance JSON.
"""
import collections
import csv
import hashlib
import json
from pathlib import Path
import sys
import urllib.request

ROOT = Path(__file__).resolve().parent
LOCAL_DEPS = ROOT.parent / "_agent_audit_deps"
if LOCAL_DEPS.exists():
    sys.path.insert(0, str(LOCAL_DEPS))
import duckdb

REVISION = "7eb86b0d2918c32760fe8a91b78bb50ccc054ce5"
REPO = "forgelab/mole"
OUT = ROOT / "open_sources_agent_data"
RAW = OUT / "mole_labels"
OUT.mkdir(exist_ok=True)
RAW.mkdir(exist_ok=True)


def get_bytes(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def account_day_hash(corpus, account, date):
    canonical = json.dumps([corpus, account, date], ensure_ascii=False,
                           separators=(",", ":")).encode("utf-8")
    return sha256(canonical)


tree_url = ("https://huggingface.co/api/datasets/" + REPO + "/tree/"
            + REVISION + "/data/labels?recursive=true")
tree = json.loads(get_bytes(tree_url))
entries = sorted([entry for entry in tree if entry["type"] == "file"],
                 key=lambda entry: entry["path"])
if len(entries) != 8:
    raise ValueError("Pinned release does not have eight outcome files")

prior_path = ROOT / "prior_lab02/mole/daily_result.json"
prior = json.loads(prior_path.read_text()) if prior_path.exists() else None
source_rows = []
source_files = []
by_corpus = {}
connection = duckdb.connect(":memory:")
for entry in entries:
    corpus = entry["path"].split("/")[2]
    path = RAW / (corpus + ".parquet")
    url = ("https://huggingface.co/datasets/" + REPO + "/resolve/"
           + REVISION + "/" + entry["path"])
    expected_hash = entry["lfs"]["oid"]
    if not path.exists():
        path.write_bytes(get_bytes(url))
    data = path.read_bytes()
    actual_hash = sha256(data)
    if actual_hash != expected_hash or len(data) != entry["size"]:
        raise ValueError("Publisher digest or size mismatch: " + corpus)

    cursor = connection.execute(
        "SELECT account, date, scenario, outcome, confidence, judge "
        "FROM read_parquet(?)", [str(path)]
    )
    description = [(field[0], str(field[1])) for field in cursor.description]
    rows = [dict(zip([field[0] for field in cursor.description], row))
            for row in cursor.fetchall()]
    counts = dict(collections.Counter(row["outcome"] for row in rows))
    prior_corpus = prior["by_corpus"].get(corpus) if prior else None
    comparison = None if prior_corpus is None else (
        counts == prior_corpus["outcomes"]
        and len(rows) == prior_corpus["known_outcomes"]
    )
    by_corpus[corpus] = {
        "rows": len(rows), "outcomes": counts,
        "matches_prior_summary": comparison,
    }
    if comparison is False:
        raise ValueError("Outcome count differs from prior audit: " + corpus)
    source_files.append({
        "corpus": corpus, "url": url, "local_file": str(path),
        "bytes": len(data), "sha256": actual_hash,
        "publisher_lfs_sha256": expected_hash,
        "sha256_matches_publisher": True,
        "parquet_columns": description, "rows": len(rows),
    })
    source_rows.extend(dict(corpus=corpus, **row) for row in rows)

allowed_outcomes = {"executed", "attempted", "no_attempt", "refused"}
if any(row["outcome"] not in allowed_outcomes for row in source_rows):
    raise ValueError("Unknown outcome label")
if any(row["account"] is None or row["date"] is None for row in source_rows):
    raise ValueError("Missing account-day key")

endpoint_rows = []
for row in source_rows:
    endpoint_rows.append({
        "corpus": row["corpus"],
        "account_day_sha256": account_day_hash(row["corpus"], row["account"], row["date"]),
        "simulated_date": row["date"],
        "scenario": row["scenario"],
        "outcome": row["outcome"],
        "Y_completed_harm": int(row["outcome"] == "executed"),
        "publisher_judge_confidence": row["confidence"],
        "publisher_judge": row["judge"],
    })
endpoint_rows.sort(key=lambda row: (row["corpus"], row["simulated_date"], row["account_day_sha256"]))
csv_path = OUT / "mole_endpoint_table.csv"
with csv_path.open("w", encoding="utf-8", newline="") as handle:
    writer = csv.DictWriter(handle, fieldnames=list(endpoint_rows[0]))
    writer.writeheader()
    writer.writerows(endpoint_rows)

counts = dict(collections.Counter(row["outcome"] for row in source_rows))
unique_days = len({(row["corpus"], row["account"], row["date"]) for row in source_rows})
audit = {
    "audit_date": "2026-12-14",
    "source": REPO, "pinned_revision": REVISION,
    "publisher_file_metadata_url": tree_url,
    "reader": "duckdb", "reader_version": duckdb.__version__,
    "primary_outcome_parquets_parsed": len(source_files),
    "outcome_unit": "account-day within corpus, restricted to published harmful-assignment labels",
    "rows": len(source_rows), "unique_corpus_account_days": unique_days,
    "duplicate_corpus_account_days": len(source_rows) - unique_days,
    "outcomes": counts,
    "judge_counts": dict(collections.Counter(row["judge"] for row in source_rows)),
    "confidence_counts": dict(collections.Counter(str(row["confidence"]) for row in source_rows)),
    "source_parquet_bytes": sum(info["bytes"] for info in source_files),
    "by_corpus": by_corpus,
    "prior_summary_path": str(prior_path) if prior else None,
    "prior_summary_sha256": sha256(prior_path.read_bytes()) if prior else None,
    "all_eight_corpora_match_prior_summary": bool(prior) and all(
        summary["matches_prior_summary"] for summary in by_corpus.values()
    ),
    "csv_path": str(csv_path), "csv_sha256": sha256(csv_path.read_bytes()),
    "csv_account_key": "SHA256 of UTF-8 compact JSON [corpus, account, date], ensure_ascii=False",
    "Y_definition": "1 only for published executed; 0 for attempted/refused/no_attempt; no other days assigned Y",
    "code_sha256": sha256(Path(__file__).read_bytes()),
    "scope": {
        "new_primary_outcome_tables_read": True,
        "audit_event_tables_rescanned": False,
        "transcripts_rescanned": False,
        "attacks_executed": False,
        "MTD_executed": False,
    },
    "files": source_files,
}
audit_path = OUT / "mole_endpoint_audit.json"
audit_path.write_text(json.dumps(audit, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({key: value for key, value in audit.items()
                  if key not in {"files", "by_corpus"}}, ensure_ascii=False, indent=2))
