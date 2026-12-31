"""Paired counting invariants. Does not read the public event file."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def check(test, *context):
    if not test:
        raise ValueError(context)


def verify():
    doc, seal = read("results388"), read("seal388")
    old = read("results381iam")
    check(doc["order"] == old["order"] and doc["seal"] == seal, "different seal")
    check(all(seal[k] == old["seal"][k] for k in ("source", "n", "reference")))
    data, baseline = doc["groups"], old["groups"]
    splits = (("all", "early", "late"), ("all", "available", "unavailable"),
              ("multiple", "multiple_regular", "multiple_warning"),
              ("multiple", "multiple_tied", "multiple_no_tie"),
              ("multiple", "early_multiple", "late_multiple"))
    targets = ("all", "early", "late", "multiple", "early_multiple", "late_multiple")
    check(data["all"]["actors"] - data["without_largest_actor"]["actors"] == 1)
    check(data["all"]["n"] - data["without_largest_actor"]["n"] >=
          data["miss_same_channel_prior"]["n"])
    for mode in seal["views"]:
        base = mode + "/fallback"
        for name in seal["methods"]:
            tag = mode + "/" + name
            for key, row in data.items():
                detail = row[tag]
                mat = detail["transitions"]
                check(len(mat) == 9 and all(type(x) is int and x >= 0 for x in mat), key)
                check(sum(mat) == row["n"], key, tag)
                check([sum(mat[i:i+3]) for i in (0, 3, 6)] == row[base]["counts"], key, tag)
                check([sum(mat[i::3]) for i in (0, 1, 2)] == detail["counts"], key, tag)
                if key in baseline:
                    check(row["actors"] == baseline[key]["actors"], key)
                    check(row[base]["counts"] == baseline[key][base]["counts"], key)
                if name == "fallback":
                    check(mat[0] + mat[4] + mat[8] == sum(mat), key)
                if name == "veto":
                    check(mat[1] + mat[3] + mat[6] + mat[7] == 0, key)
                if name == "strict" and key in ("multiple_warning", "context_warning"):
                    check(detail["counts"] == [0, 0, row["n"]], key)
                if name == "strict" and key == "multiple_regular":
                    check(detail == row[mode + "/fit"], key)
            for total, a, b in splits:
                part = [i+j for i,j in zip(data[a][tag]["transitions"],
                                           data[b][tag]["transitions"], strict=True)]
                check(part == data[total][tag]["transitions"], tag, total)
            passed = []
            for group in targets:
                c, w, u = data[group][tag]["counts"]
                if 5*c >= 4*(c+w+u) and 20*w <= c+w+u:
                    passed.append(group)
            print(tag, len(passed), "/ 6", *passed)


if __name__ == "__main__":
    verify()
