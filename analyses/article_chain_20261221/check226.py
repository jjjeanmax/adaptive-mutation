"""Second, retrospective implementation of the GUIDE pair separation check.

Rebuild the original sample, then subset the CSV to the selected pairs.
Use actual value tuples throughout. Prints aggregate counts only.
"""
import csv
from collections import Counter
import json
from pathlib import Path
import sys

import check217b as audit

FIVE = ("ApplicationId", "OAuthApplicationId", "ResourceIdName", "ResourceType",
        "AntispamDirection")
EXTRA = ("Url", "IpAddress", "FolderPath", "FileName", "EmailClusterId",
         "OSFamily", "OSVersion", "CountryCode")


def collect(path, wanted):
    out = {k:set() for k in wanted}
    with path.open(encoding="utf-8-sig", newline="") as src:
        it = csv.reader(src)
        columns = next(it)
        names = {name:i for i, name in enumerate(columns)}
        for row in it:
            key = int(row[names["OrgId"]]), int(row[names["IncidentId"]])
            if key not in out or row[names["Timestamp"]] != wanted[key]:
                continue
            typ = row[names["EntityType"]]
            value = row[names[audit.FIELDS[typ]]] if typ in audit.FIELDS else ""
            fields = tuple(row[names[k]] for k in audit.SIGNAL + FIVE + EXTRA)
            out[key].add(fields + (value,))
    audit.require(all(out.values()), "unobserved member")
    return out


def compare(rows, pairs):
    def detail(key):
        return {r[:11] for r in rows[key]}

    tally = Counter()
    for x, y in pairs:
        tally["n"] += 1
        tally["five_fields"] += detail(x) != detail(y)
        tally["expanded"] += rows[x] != rows[y]
        for i, name in enumerate(FIVE, 6):
            tally[name] += ({(r[:6], r[i]) for r in rows[x]} !=
                            {(r[:6], r[i]) for r in rows[y]})
    return tally


def run(test, train):
    pins = json.loads(Path(__file__).with_name("sealed226.json").read_bytes())
    audit.verify(test, pins["reference"])
    audit.verify(train, pins["target"])
    keys, fillers, _ = audit.reference(test)
    known = {org for org, _ in keys}
    first, labels, _ = audit.target(audit.observations(train, True), known, keys, fillers)
    stamps = {key:v[0].strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
              for key, v in first.items()}
    pairs, _ = audit.match(first)
    audit.require(len(pairs) == pins["pairs"], "pair count")
    mixed = [(x, y) for x, y in pairs if {labels[x], labels[y]} == {"BP", "TP"}]
    orgs = Counter(x[0] for x, _ in mixed)
    small = [(x, y) for x, y in mixed if orgs[x[0]] != max(orgs.values())]
    audit.require((len(mixed), len(small)) == (1054, 767), "mixed pairs")
    rows = collect(train, {k:stamps[k] for pair in mixed for k in pair})
    audit.verify(train, pins["target"])
    return dict(all=compare(rows, mixed), without_leader=compare(rows, small))


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]), Path(sys.argv[2])), indent=2, sort_keys=True))
