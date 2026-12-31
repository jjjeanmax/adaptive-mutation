"""Check run cards against the same 396Б attempts. No new sample or live delivery claim."""
from collections import Counter
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, Request

import actor396b as m


def fetch(opener, path):
    request = Request("https://api.github.com/repos/TanStack/router/actions/runs/" + path,
                      headers={"Accept": "application/vnd.github+json"})
    try:
        with opener.open(request, timeout=20) as response:
            d = json.loads(response.read(1_000_000))
        return {key: d[key] for key in ("id", "run_attempt", "head_sha", "run_started_at",
                                          "created_at")} | {
            "repository": d["repository"]["full_name"],
            "actors": m.Actors(*[(d.get(k) or {}).get("id") for k in ("actor", "triggering_actor")])
        }
    except HTTPError as exc:
        if exc.code != 404:
            raise SystemExit(f"Stopped on HTTP {exc.code}, no retries.") from None
        return None
    except (URLError, OSError, KeyError, ValueError, AttributeError, TypeError):
        raise SystemExit("Stopped on unavailable or malformed metadata.") from None


def verify(card, row):
    if card is None:
        return "http_404"
    if (card["repository"].lower() != "tanstack/router" or card["id"] != row["run"]
            or not m.positive(card["id"]) or not m.positive(card["run_attempt"])
            or card["head_sha"] != row["revision"] or card["created_at"] != row["created"]):
        return "identity_mismatch"
    if card["run_attempt"] != row["attempt"]:
        return "other_attempt"
    if card["run_started_at"] != row["started"]:
        return "start_mismatch"
    if not all(map(m.positive, card["actors"])):
        return "partial"
    return "complete"


def compare(rows, fetch_card):
    items = m.attempts(rows)
    indexed = {(row["run"], row["attempt"]): row for row in rows}
    primary, combined, runs = {}, {}, {}
    matrix, actions, statuses = Counter(), Counter(), Counter()
    for item in items:
        run, attempt = item.key
        row = indexed[item.key]
        direct = fetch_card(f"{run}/attempts/{attempt}")
        if run not in runs:
            runs[run] = fetch_card(str(run))
        alt = runs[run]
        a, b = verify(direct, row), verify(alt, row)
        statuses[a] += 1
        matrix[a + "__" + b] += 1
        primary[item.key] = direct["actors"] if a == "complete" else m.MISSING
        if a == "complete" and b == "complete":
            if direct["actors"] == alt["actors"]:
                actions["agree"] += 1
                combined[item.key] = direct["actors"]
            else:
                actions["conflict"] += 1
                combined[item.key] = m.MISSING
        elif a == "http_404" and b == "complete":
            combined[item.key] = alt["actors"]
            actions["restored"] += 1
        else:
            actions["attempt_only" if a == "complete" else "unknown"] += 1
            combined[item.key] = primary[item.key]
    return dict(attempts=len(items), runs=len(runs), attempt_status=dict(statuses),
                attempt_card__run_card=dict(matrix), checks=dict(actions),
                primary=m.summarize(items, primary), combined=m.summarize(items, combined))


def main():
    base = Path(__file__).parent
    rows = json.loads((base / "jobs296.json").read_text("utf-8"))["jobs"]
    original = json.loads((base / "actor396b.json").read_text("utf-8"))
    opener = build_opener(m.NoRedirect())
    try:
        result = compare(rows, lambda path: fetch(opener, path))
    except SystemExit as exc:
        result = dict(status="incomplete", reason=str(exc), source_rows=len(rows),
                      original_attempt_status=original["metadata"], checks=None, combined=None,
                      reproduced=None)
        Path("recovery396b.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                            encoding="utf-8")
        raise
    result["status"] = "complete"
    result["reproduced"] = (result["attempt_status"] == original["metadata"]
                            and all(v == original[k] for k, v in result["primary"].items()))
    Path("recovery396b.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    print({k: v for k, v in result.items() if k not in ("primary", "combined")})


if __name__ == "__main__":
    main()
