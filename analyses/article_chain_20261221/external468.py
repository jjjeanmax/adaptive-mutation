"""Check ambiguity of the provider's published aggregate tactic mapping.

No operations, users, samples or individual technique IDs are reported.
Only the JSON literal is parsed. No browser, script execution or file cache.
"""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request

NAV = "https://red.anthropic.com/2026/attack-navigator/navigator"
ARTICLE = "https://www.anthropic.com/research/attack-navigator"
SHA = "914fa1e3bef9250bf86ccafbdf67b8a6ed668eb071a56001cb0ae3a02efb7255"
LABELS = ("Reconnaissance", "Initial Access", "Discovery", "Lateral Movement", "Collection")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, chunk):
        if chunk.strip() and len(chunk) < 3500:
            self.lines.append(chunk.strip())


def read(url):
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(NoRedirect()).open(req, timeout=20) as response:
        data = response.read(4_000_001)
    if len(data) > 4_000_000:
        raise ValueError("Check unexpected source size")
    return data


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify_report():
    doc = Text()
    doc.feed(read(ARTICLE).decode("utf-8"))
    text = " ".join(" ".join(doc.lines).split()).lower()
    for marker in ("832 accounts", "13,873 actions", "54 of 832",
                   "and lateral movement (0.7%)", "99% of observations",
                   "the final data extraction", "human-directed"):
        require(marker in text, "Recheck provider report")


def analyze():
    raw = read(NAV)
    require(sha256(raw).hexdigest() == SHA, "Recheck published version of Navigator")
    bundle = json.JSONDecoder().raw_decode(raw.decode("utf-8").split("const BUNDLE = ", 1)[1])[0]
    rows = bundle["enterprise"]
    labels = bundle["mapping_enterprise"]["tactic_to_techniques"]
    accounts = bundle["meta"]["total_actors"]
    total = bundle["meta"]["total_observations"]
    memberships = {code: set() for code in rows}
    for group in labels.values():
        for family in group["techniques"]:
            for entry in [family] + family.get("sub_techniques", []):
                if entry["id"] in memberships:
                    memberships[entry["id"]].add(group["tactic_name"])

    # Never add child counts to an aggregate family weight.
    top = {code: row["count"] for code, row in rows.items() if "." not in code}
    children = {code: row["count"] for code, row in rows.items() if "." in code}
    for code, row in rows.items():
        require(0 < row["n_actors"] <= min(row["count"], accounts), "Invalid prevalence")
        require(abs(100*row["n_actors"]/accounts-row["pct_actors"]) <= 0.050001,
                "Prevalence denominator changed")
    residual = top.copy()
    for child, weight in children.items():
        parent = child.split(".")[0]
        require(parent in top, "Orphan classification")
        residual[parent] -= weight
        require(rows[child]["n_actors"] <= rows[parent]["n_actors"], "Check parent count")
    require(min(residual.values()) >= 0, "Inconsistent aggregate counts")
    require(all(memberships[code] for code in top), "Missing family mapping")

    def distribution(weights):
        return {k: sum(w for code, w in weights.items() if len(memberships[code]) == k)
                for k in range(5)}

    # Classify ambiguity BEFORE restricting the dictionary to five labels.
    part = set(LABELS)
    by_label = {}
    for label in LABELS:
        by_label[label] = {
            "unique_weight": sum(w for c, w in top.items() if memberships[c] == {label}),
            "possible_weight": sum(w for c, w in top.items() if label in memberships[c]),
        }
    touched = sum(w for c, w in top.items() if memberships[c] & part)
    unambiguous = sum(row["unique_weight"] for row in by_label.values())
    false_unique = sum(w for c, w in top.items()
                       if len(memberships[c]) > 1 and len(memberships[c] & part) == 1)
    multi = sum(w for c, w in top.items() if len(memberships[c] & part) > 1)
    require(touched == unambiguous + false_unique + multi, "Overlapping groups")
    require(sum(top.values()) == sum(distribution(top).values()), "Missing families")
    require(sum(memberships[c] != memberships[c.split(".")[0]] and bool(memberships[c])
                for c in children) == 0, "Child mapping differs from parent")
    require(sum(top.values()) == 13_744 and total == 13_873, "Unexpected population")
    return {
        "provider_accounts": accounts, "provider_observations": total,
        "tactic_count": len(labels), "parent_rows": len(top), "child_rows": len(children),
        "parent_weight": sum(top.values()), "child_weight": sum(children.values()),
        "parent_weight_by_number_of_tactics": distribution(top),
        "conditional_child_plus_residual_weight_by_number_of_tactics":
            distribution({**residual, **children}),
        "unmapped_child_rows": sum(not memberships[c] for c in children),
        "selected": by_label, "selected_union_weight": touched,
        "unique_before_restriction": unambiguous,
        "appear_unique_only_after_restriction": false_unique,
        "still_ambiguous_after_restriction": multi,
        "false_unique_share_among_projected_singletons_pct":
            round(100*false_unique/(unambiguous+false_unique), 4),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Also check source article markers")
    args = parser.parse_args()
    if args.verify:
        verify_report()
    print(json.dumps({"article_checked": args.verify, **analyze()}, indent=2))
