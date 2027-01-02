"""Offline 472R aggregate audit. No network, Parquet, model code or writes.

The local plan and code match f11ca5d9. Results were released in 8ed3c39b.
File and vector digests below identify the published manifest. Recomputing
those underlying digests would require the original data and redset472.py.
"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCES = {
    "PLAN472R.md": "e404212bb59678507709970cb07dff4a68402dd476d4b0cfec9498d9acfb0f47",
    "redset472.py": "b8e333e50c0b27c1055cda2897d2734abc132bc5aa29cca53e5ab405e48c142f",
}
MANIFEST = "1730f9291dbc56eff3bdf33287fce04602fd6dc307555107f0a6efc29f92eee7"
DOCUMENT = "2db766c385fae1dea8ab85716eaa6eaec6619dc4b360b485993180aea5a88e59"
GROUP = ("last_user", "select_user_0", "select_user_250", "select_db_0", "select_db_250")
LINKS = """n cached uncached bad_select_duration unaborted_select missing_arrival_fields
           missing_id duplicate_ids duplicate_rows missing_link missing_source ambiguous_source
           unique_source uncached_with_link comparable_users comparable_dbs different_db
           different_user earlier source_select earlier_select available_0 available_250"""
RULE = """offered absent ties correct correct_other_user wrong_source unresolved missed
          false_on_uncached withheld_on_uncached gained lost added_false removed_false"""


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def counts(row, columns):
    require(set(row) == set(columns.split()), "columns")
    require(all(type(v) is int and v >= 0 for v in row.values()), "integer")


def table(data):
    links, rules = data["links"], data["rules"]
    counts(links, LINKS)
    require(set(rules) == set(GROUP), "rules")
    pos, neg = links["cached"], links["uncached"]
    require(links["n"] == pos + neg > 0, "denominator")
    require(links["bad_select_duration"] <= links["unaborted_select"] <= links["n"], "duration")
    require(pos == sum(links[k] for k in ("unique_source", "missing_link", "missing_source",
                                          "ambiguous_source")), "link partition")
    # Observed in these particular six files, not a population assumption.
    require(not any(links[k] for k in ("missing_arrival_fields", "missing_id", "duplicate_ids",
                                       "duplicate_rows", "different_db", "uncached_with_link")),
            "key quality")
    require(links["available_250"] <= links["available_0"] <= links["earlier_select"],
            "delayed source")
    require(links["different_user"] <= pos == links["unique_source"] == links["earlier"]
            == links["source_select"] == links["earlier_select"] == links["comparable_users"]
            == links["comparable_dbs"], "attribution")
    base = rules["last_user"]
    for rule in GROUP:
        r = rules[rule]
        counts(r, RULE)
        correct, false = r["correct"], r["false_on_uncached"]
        require(pos == correct + r["wrong_source"] + r["unresolved"] + r["missed"],
                "positive partition")
        require(neg == false + r["withheld_on_uncached"], "negative partition")
        require(r["offered"] == pos - r["missed"] + false, "offers")
        require(r["absent"] + r["ties"] == r["withheld_on_uncached"] + r["missed"], "abstain")
        require(r["unresolved"] == r["missed"] == r["ties"] == 0, "observed completeness")
        cross = r["correct_other_user"]
        require(cross <= min(correct, links["different_user"])
                and correct - cross <= pos - links["different_user"], "users")
        if "user" in rule:
            require(cross == 0 and r["added_false"] == 0, "same user")
        if rule == "last_user":
            require(r["gained"] == r["lost"] == r["removed_false"] == 0, "self comparison")
        else:
            require(correct <= links["available_" + rule.split("_")[-1]], "source deadline")
        # Reconstruct the four cells of each paired comparison, including
        # the intersection and the cases where neither rule gives a hit.
        for size, name, added, removed in (
                (pos, "correct", "gained", "lost"),
                (neg, "false_on_uncached", "added_false", "removed_false")):
            both = base[name] - r[removed]
            neither = size - base[name] - r[added]
            require(both >= 0 and neither >= 0 and both + r[added] == r[name], "paired")
        require(cross <= r["gained"], "cross-user gain")
    # With no ties or missing keys the available candidate sets are nested.
    # This implies monotonicity of offers, never of the number of correct hits.
    for scope in ("user", "db"):
        require(rules[f"select_{scope}_250"]["offered"] <= rules[f"select_{scope}_0"]["offered"],
                "late offers")
    for delay in ("0", "250"):
        user, database = (rules[f"select_{scope}_{delay}"] for scope in ("user", "db"))
        require(user["offered"] <= database["offered"], "wider scope")
        require(database["correct"] - database["correct_other_user"] <= user["correct"],
                "same-user projection")


def audit(doc):
    require(set(doc) == {"source", "files", "total"}
            and doc["source"] == "https://s3.amazonaws.com/redshift-downloads/redset", "origin")
    rows = doc["files"]
    expected = [f"{mode}/parts/{i}.parquet" for mode, ids in
                [("serverless", (24, 53, 105)), ("provisioned", (159, 59, 60))] for i in ids]
    require([r["file"] for r in rows] == expected, "control files")
    require(digest([(r["file"], r["sha256"], r["predictions_sha256"]) for r in rows]) ==
            MANIFEST, "published manifest")
    for item in rows + [doc["total"]]:
        table(item)
    for arm in (None, *GROUP):
        subset = [r["rules"][arm] if arm else r["links"] for r in rows + [doc["total"]]]
        for key, total in subset[-1].items():
            require(sum(r[key] for r in subset[:-1]) == total, "sum")


def negative_tests(doc):
    # Check before the final document hash, so arithmetic faults cannot
    # be mistaken for successful detection by digest comparison alone.
    edits = [
        ("control files", ("files", 0), {"file": "serverless/parts/131.parquet"}),
        ("published manifest", ("files", 0), {"predictions_sha256": "0"*64}),
        ("integer", ("files", 0, "links"), {"cached": False}),
        ("denominator", ("files", 0, "links"), {"n": 74116}),
        ("link partition", ("files", 1, "links"), {"ambiguous_source": 1}),
        ("delayed source", ("files", 1, "links"), {"available_250": 800}),
        ("source deadline", ("files", 1, "links"), {"available_250": 100}),
        ("negative partition", ("total", "rules", "last_user"), {"false_on_uncached": 392440}),
        ("paired", ("total", "rules", "select_db_0"), {"gained": 9999}),
        ("paired", ("total", "rules", "select_db_0"), {"added_false": 26, "removed_false": 186}),
        ("same user", ("total", "rules", "select_user_0"), {"correct_other_user": 1}),
        ("sum", ("total", "links"), {"bad_select_duration": 17}),
    ]
    for label, path, changes in edits:
        case = deepcopy(doc)
        part = case
        for key in path:
            part = part[key]
        part.update(changes)
        try:
            audit(case)
        except ValueError as exc:
            require(str(exc) == label, ("unexpected rejection", path, str(exc)))
        else:
            raise ValueError(("alteration accepted", path))
    return len(edits)


def main():
    for name, pin in SOURCES.items():
        require(sha256((HERE / name).read_text("utf-8").encode()).hexdigest() == pin, name)
    doc = json.loads((HERE / "results472r.json").read_text("utf-8-sig"))
    audit(doc)
    rejected = negative_tests(doc)
    require(digest(doc) == DOCUMENT, "published results")
    links, rules = doc["total"]["links"], doc["total"]["rules"]
    print("472R offline checks passed for 6 files and 5 rules,", rejected, "alterations rejected")
    print("queries", links["n"], "cached", links["cached"], "other user", links["different_user"])
    for name in GROUP:
        r = rules[name]
        print(name, "correct/cached", f"{r['correct']}/{links['cached']}",
              "offers", r["offered"], "false/negative", f"{r['false_on_uncached']}/{links['uncached']}")
    # Post hoc concentration check. Keep every file in the main comparison.
    big = max(doc["files"], key=lambda f: f["links"]["cached"])
    other = links["cached"] - big["links"]["cached"]
    print("Excluding the largest cached-query group (descriptive only)", big["file"])
    for name in GROUP[:3]:
        print(name, rules[name]["correct"] - big["rules"][name]["correct"], "of", other)


if __name__ == "__main__":
    main()
