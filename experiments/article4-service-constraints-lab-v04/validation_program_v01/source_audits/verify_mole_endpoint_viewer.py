"""Compare all published endpoint rows from the viewer with pinned Parquets."""
import collections
import concurrent.futures
import hashlib
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
LOCAL_DEPS = ROOT.parent / "_agent_audit_deps"
if LOCAL_DEPS.exists():
    sys.path.insert(0, str(LOCAL_DEPS))
import duckdb

OUT = ROOT / "open_sources_agent_data"
AUDIT = json.loads((OUT / "mole_endpoint_audit.json").read_text())
REPO = AUDIT["source"]
REVISION = AUDIT["pinned_revision"]


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def fetch_page(item):
    corpus, offset = item
    query = urllib.parse.urlencode({
        "dataset": REPO, "config": "labels", "split": corpus,
        "offset": offset, "length": 100,
    })
    url = "https://datasets-server.huggingface.co/rows?" + query
    result = get_json(url)
    if result["partial"] or any(r["truncated_cells"] for r in result["rows"]):
        raise ValueError("Incomplete viewer response")
    return corpus, url, result


before = get_json("https://huggingface.co/api/datasets/" + REPO)["sha"]
if before != REVISION:
    raise ValueError("Viewer main no longer equals pinned revision")
work = [(corpus, offset) for corpus, data in AUDIT["by_corpus"].items()
        for offset in range(0, data["rows"], 100)]
viewer_rows = collections.defaultdict(list)
urls = []
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    for corpus, url, result in pool.map(fetch_page, work):
        if result["num_rows_total"] != AUDIT["by_corpus"][corpus]["rows"]:
            raise ValueError("Source total differs")
        viewer_rows[corpus].extend(result["rows"])
        urls.append(url)
after = get_json("https://huggingface.co/api/datasets/" + REPO)["sha"]
if after != before:
    raise ValueError("Source revision changed")

comparisons = {}
connection = duckdb.connect(":memory:")
for source in AUDIT["files"]:
    corpus = source["corpus"]
    cursor = connection.execute("SELECT * FROM read_parquet(?)", [source["local_file"]])
    names = [field[0] for field in cursor.description]
    local = [dict(zip(names, row)) for row in cursor.fetchall()]
    remote = sorted(viewer_rows[corpus], key=lambda row: row["row_idx"])
    if [row["row_idx"] for row in remote] != list(range(len(local))):
        raise ValueError("Non-contiguous viewer rows")
    matches = all(canonical(a) == canonical(b["row"]) for a, b in zip(local, remote))
    comparisons[corpus] = {"rows": len(local), "every_field_and_row_matches": matches}
    if not matches:
        raise ValueError("Viewer differs from pinned Parquet: " + corpus)

result = {
    "pinned_revision": REVISION,
    "viewer_main_revision_before": before, "viewer_main_revision_after": after,
    "rows_compared": sum(row["rows"] for row in comparisons.values()),
    "all_rows_and_all_fields_match": all(row["every_field_and_row_matches"] for row in comparisons.values()),
    "by_corpus": comparisons, "viewer_urls": urls,
    "verification_code_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
}
(OUT / "mole_viewer_crosscheck.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps({key: value for key, value in result.items()
                  if key not in {"by_corpus", "viewer_urls"}}, indent=2))
