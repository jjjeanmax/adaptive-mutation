"""Passive historical comparison. No logs, files, patch or secret endpoints."""
from collections import Counter
from datetime import date, datetime, timedelta
from functools import lru_cache
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

REDIS = ("RediSearch/RediSearch", date(2026, 12, 13), {"held": (49366189302,)})
BEX = ("bex-co/bex", date(2026, 12, 14), {
    "early": (49508661031, 49508679376, 49509397287),
    "log": (49515784779, 49515789844, 49515794602, 49516163478),
    "scheduled": (49562161847,)})
OUTCOMES = ("neither", "branch_only", "merge_only", "both")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(test, error):
    if not test:
        raise ValueError(error)


def get(repository, path):
    request = Request(f"https://api.github.com/repos/{repository}/{path}",
                      headers={"Accept": "application/vnd.github+json",
                               "User-Agent": "Lab02-public-registration-metadata"})
    try:
        with build_opener(NoRedirect()).open(request, timeout=25) as f:
            raw = f.read(12_000_001)
            require(len(raw) < 12_000_001, "oversize response")
            return json.loads(raw), None
    except HTTPError as exc:
        return None, f"http_{exc.code}"
    except (TimeoutError, URLError, OSError, ValueError):
        return None, "metadata_unavailable"


def stamp(value):
    dt = datetime.fromisoformat(value)
    require(dt.tzinfo is not None, "timezone missing")
    return int(dt.timestamp())


def minimal(repository, row):
    require(row["repository"]["full_name"].lower() == repository.lower(), "repository")
    require(type(row["id"]) is int and row["id"] > 0, "id")
    return {k: row.get(k) for k in ("id", "event", "head_sha", "head_branch",
                                    "created_at", "workflow_id")}


def batch(repository, start, end, push):
    window = f"{start}..{end}"
    key = "event=push&" if push else ""
    payload, error = get(repository, f"actions/runs?{key}created={window}&per_page=100")
    if error:
        return [], {"error": error}
    rows = [minimal(repository, r) for r in payload["workflow_runs"]]
    require(len(rows) == len({r["id"] for r in rows}) and len(rows) <= 100, "batch")
    for row in rows:
        t = date.fromisoformat(row["created_at"][:10])
        require(start <= t <= end and (not push or row["event"] == "push"), "filter")
    rows.sort(key=lambda r: (r["created_at"], r["id"]), reverse=True)
    return rows, {"api_total": payload["total_count"], "observed": len(rows)}


@lru_cache(maxsize=32)
def pull_index(repository, revision):
    if type(revision) is not str or re.fullmatch("[a-f0-9]{40}", revision) is None:
        return None, "missing_revision"
    rows, error = get(repository, f"commits/{revision}/pulls?per_page=100")
    if error:
        return None, error
    require(type(rows) is list, "pulls")
    return [(p.get("merged_at"), p.get("merge_commit_sha"),
             ((p.get("base") or {}).get("repo") or {}).get("full_name"),
             (p.get("base") or {}).get("ref")) for p in rows], None


def absent(repository, row, matches, error):
    if error or not all(row.get(k) for k in ("head_branch", "head_sha", "created_at")):
        return None, error or "missing_key"
    equal = unknown = False
    for at, sha, target, branch in matches:
        if at is None:  # no recorded merge
            continue
        if not (target and branch and sha):
            unknown = True
            continue
        if (target.lower(), branch, sha) != (
                repository.lower(), row["head_branch"], row["head_sha"]):
            continue
        seconds = stamp(row["created_at"]) - stamp(at)
        if seconds > 0:
            return False, "earlier"
        equal |= seconds == 0
    if len(matches) >= 100 or unknown:
        return None, "partial"
    return True, "equal" if equal else "not_observed"


def choose(rows, kinds):
    chosen, seen = [], set()
    for kind in sorted(kinds):
        for row in rows:
            if row["event"] != kind or not row["head_sha"] or (kind, row["head_sha"]) in seen:
                continue
            seen.add((kind, row["head_sha"]))
            chosen.append(row)
            if sum(v["event"] == kind for v in chosen) == 3:
                break
    return chosen


def evaluate(repo, day, groups):
    past, history = batch(repo, day - timedelta(days=2), day - timedelta(days=1), True)
    branches = Counter(r["head_branch"] for r in past)
    modal = {b for b in branches if branches[b] == max(branches.values())}
    if not past or None in branches or "" in branches:
        modal.clear()

    observed, errors = {}, {}
    for ids in groups.values():
        for i in ids:
            row, error = get(repo, f"actions/runs/{i}")
            if error:
                errors[i] = error
                continue
            require(row["id"] == i and row["created_at"][:10] == str(day+timedelta(days=1)),
                    "wrong report reference")
            observed[i] = minimal(repo, row)
    kinds = {r["event"] for r in observed.values() if r["event"]}
    flows = {r["workflow_id"] for r in observed.values() if r["workflow_id"]}
    background, pool = batch(repo, day, day, False)
    controls = choose(background, kinds)

    def count(ids):
        joint = Counter({k: 0 for k in OUTCOMES})
        reasons, events = Counter(), Counter()
        for i in ids:
            if i in errors:
                joint["unavailable"] += 1
                reasons["card_" + errors[i]] += 1
                continue
            r = observed[i]
            events[r["event"]] += 1
            flag, reason = absent(repo, r, *pull_index(repo, r["head_sha"]))
            reasons[reason] += 1
            if not modal or not r["head_branch"] or flag is None:
                joint["unavailable"] += 1
            else:
                joint[OUTCOMES[int(r["head_branch"] not in modal) + 2 * int(flag)]] += 1
        require(sum(joint.values()) == len(ids), "denominator")
        return {"n": len(ids), "signals": dict(joint), "merge_evidence": dict(reasons),
                "events": dict(events)}

    require(not set(observed).intersection(r["id"] for r in controls), "overlap")
    observed.update((r["id"], r) for r in controls)
    return dict(history=history, modes=len(modal), background_pool=pool,
                reported={k: count(v) for k, v in groups.items()},
                background=count([r["id"] for r in controls]),
                same_workflow_and_event=count([r["id"] for r in controls if any(
                    r["workflow_id"] in flows and r["workflow_id"] == observed[i]["workflow_id"]
                    and r["event"] == observed[i]["event"]
                    for group in groups.values() for i in group if i not in errors)]))


if __name__ == "__main__":
    print(json.dumps({"redis": evaluate(*REDIS), "bex": evaluate(*BEX)},
                     sort_keys=True, indent=2))
