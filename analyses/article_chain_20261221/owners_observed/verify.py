"""Reproduce one public, matched Kubernetes approval example. Read-only."""

import hashlib
import json
import re
from datetime import datetime
from urllib.request import Request, urlopen

import yaml


REPO = "kubernetes/kubernetes"
API = f"https://api.github.com/repos/{REPO}/"
RAW = f"https://raw.githubusercontent.com/{REPO}/"
HEAD = "b93c4b1af246fed0270a1819dbc6e909a3b31d1c"
MERGE = "126bbe7c9b36e6db9287a2e1bd1fbc79d6b27007"
PARENT = "hack/OWNERS"
NESTED = "hack/kube-api-linter/OWNERS"
PINS = {
    "OWNERS_ALIASES": "6456673891de917d2bfb4e10ac449f01358c326b752b72103e32522fdbbee3b3",
    PARENT: "11ce06f3858d99e367f1834a3087941c77e4478d25785945c072c0fc8dfb47c3",
    NESTED: "e1cdb1429c938c7dbdc63386f18d35c0ea0995ab328a968f4d416a6257575e3d",
}
# Prior public merges into master. A Git author/committer date alone is insufficient.
PRIOR = (
    (140077, "4f711496824163f8d6b2ceecdb58b418538fbf69"),
    (138452, "a1f910169df091804919dd8276690956543aba87"),
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(url):
    request = Request(url, headers={"User-Agent": "owners-observed-study/1"})
    with urlopen(request, timeout=30) as response:
        require('rel="next"' not in response.headers.get("Link", ""), "Incomplete page")
        return response.read()


def api(path):
    return json.loads(read(API + path))


def policy_at(number, sha, before):
    pr = api(f"pulls/{number}")
    require(pr["base"]["ref"] == "master" and pr["merge_commit_sha"] == sha
            and pr["merged_at"] and pr["merged_at"] < before, "Unverified prior merge")
    rules = {}
    for path, digest in PINS.items():
        data = read(RAW + sha + "/" + path)
        require(hashlib.sha256(data).hexdigest() == digest, "Policy bytes changed")
        rules[path] = yaml.safe_load(data)
    return rules


def membership(rules, path, actor, expand=True):
    """Direct approvers plus one level of aliases for these pinned scopes only."""
    scope = rules[path]
    require(scope["options"]["no_parent_owners"] is True, "Unexpected inheritance")
    aliases = rules["OWNERS_ALIASES"]["aliases"]
    members = set()
    for entry in scope["approvers"]:
        if entry in aliases:
            require(not set(aliases[entry]).intersection(aliases), "Nested alias")
            if expand:
                members.update(aliases[entry])
        else:
            members.add(entry)
    return actor.casefold() in {name.casefold() for name in members}


def evaluate():
    timeline = api("issues/139242/timeline?per_page=100")
    commits = [r["sha"] for r in timeline if r["event"] == "committed"]
    require(commits == [HEAD] and not any("force_pushed" in r["event"] for r in timeline),
            "Changed revision history")
    files = api("pulls/139242/files?per_page=100")
    paths = {r["filename"] for r in files}
    require(len(paths) == 25 and {"hack/golangci.yaml", "hack/golangci-hints.yaml",
                                "hack/kube-api-linter/exceptions.yaml"} <= paths
            and paths.isdisjoint(PINS), "Changed file set")
    comments = {r["id"]: r for r in timeline if r["event"] == "commented"}
    commands = sorted((r for r in comments.values()
                       if re.search(r"^/approve[ \t\r]*$", r["body"], re.M)),
                      key=lambda x: x["created_at"])
    require([r["id"] for r in commands] == [4866202604, 4906838593], "Command list changed")
    require(len({r["user"]["id"] for r in commands}) == 2, "Expected two actors")
    start, end = comments[4515476949], comments[4906841094]
    require(all(r["created_at"] == r["updated_at"] for r in [start, *commands, end]),
            "Edited comment")
    require(start["created_at"] < commands[0]["created_at"] < commands[1]["created_at"],
            "Unexpected chronology")
    scopes = re.findall(r"\[([^\]]*OWNERS)\]", start["body"])
    require(start["body"].startswith("[APPROVALNOTIFIER]") and "NOT APPROVED" in start["body"]
            and len(set(scopes)) == 6 and {PARENT, NESTED} <= set(scopes), "Initial scope list")

    rights = []
    for command, (number, sha) in zip(commands, PRIOR):
        rules = policy_at(number, sha, command["created_at"])
        user = command["user"]["login"]
        rights.append((membership(rules, PARENT, user), membership(rules, NESTED, user),
                       membership(rules, NESTED, user, expand=False)))

    # Independent timeline observations at PR level, excluded from the membership check.
    labels = [r for r in timeline if r["event"] in {"labeled", "unlabeled"}
              and r["label"]["name"] == "approved"]
    require(len(labels) == 1 and labels[0]["event"] == "labeled", "Approval history changed")
    label = labels[0]["created_at"]
    merges = [r for r in timeline if r["event"] == "merged"]
    require(len(merges) == 1 and merges[0]["commit_id"] == MERGE, "Merge changed")
    require([p["sha"] for p in api("commits/" + MERGE)["parents"]][1:] == [HEAD],
            "Changed PR head at merge")
    require(commands[1]["created_at"] < end["created_at"] < label < merges[0]["created_at"],
            "Unexpected outcome times")
    require(end["body"].startswith("[APPROVALNOTIFIER]") and "NOT APPROVED" not in end["body"]
            and all("~~[" + path + "]" in end["body"] for path in scopes)
            and all(r["user"]["login"] in end["body"] for r in commands),
            "Final confirmation changed")
    parent, nested, direct = zip(*rights)
    require(parent == (True, True) and nested == (False, True) and not any(direct),
            "Observed rights differ from the documented pair")
    since_second = (datetime.fromisoformat(label.replace("Z", "+00:00"))
                    - datetime.fromisoformat(commands[1]["created_at"].replace("Z", "+00:00")))
    return {
        "pull_requests": 1,
        "changed_files": len(paths),
        "reported_scopes": len(set(scopes)),
        "commands": len(commands),
        "parent_members": sum(parent),
        "nested_members": sum(nested),
        "nested_nonmembers": len(nested) - sum(nested),
        "extra_members_if_parent_inherited": sum(p and not n for p, n in zip(parent, nested)),
        "missed_members_if_alias_ignored": sum(n and not d for n, d in zip(nested, direct)),
        "approved_labels_between_commands": sum(commands[0]["created_at"] < r["created_at"]
                                                < commands[1]["created_at"] for r in labels),
        "approved_labels_after_second": sum(r["created_at"] > commands[1]["created_at"]
                                            for r in labels),
        "second_to_approved_label_seconds": int(since_second.total_seconds()),
        "merged_pull_requests": len(merges),
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
