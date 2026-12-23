"""Сравнение цели запроса до проверки с веткой фактически выполненного слияния."""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path

SNAPSHOT = Path(__file__).with_name("observations.json")
SECOND = timedelta(seconds=1)


def verify(data):
    rows = data["merges"]
    if len(rows) != 2 or not data["consecutive"] or not data["tree_restored"]:
        raise ValueError("Нет подтверждения последовательной отмены")
    offsets = []
    times = []
    for row in rows:
        opened, start, end, merge = [datetime.fromisoformat(row[k].replace("Z", "+00:00"))
                                      for k in ("opened", "ci_start", "last_job", "merged")]
        if not (opened <= start <= end < merge and row["successful_jobs"] == 3):
            raise ValueError("Нет полной предшествующей проверки")
        change = row["change"]
        if change is not None:
            change = datetime.fromisoformat(change.replace("Z", "+00:00"))
            if not end < change < merge:
                raise ValueError("Смена цели вне интервала после проверки")
        if row["original"] != ("integration" if change else "main") or row["final"] != "main":
            raise ValueError("История цели не согласуется с результатом")
        offsets.append({
            "last_job_to_merge_s": (merge - end) // SECOND,
            "last_job_to_change_s": (change - end) // SECOND if change else None,
            "change_to_merge_s": (merge - change) // SECOND if change else None,
            "target_matches": row["original"] == row["final"],
        })
        times.append(merge)
    if times[1] <= times[0] or [x["target_matches"] for x in offsets] != [False, True]:
        raise ValueError("Не подтверждена последовательность целей")
    return {"offsets": offsets, "restore_after_s": (times[1] - times[0]) // SECOND}


def fetch_live():
    import html
    import re
    from urllib.request import urlopen

    def api(path):
        with urlopen("https://api.github.com/repos/paulj3000/learning/" + path, timeout=30) as r:
            return json.load(r)

    def page(path):
        with urlopen("https://github.com/paulj3000/learning/" + path, timeout=30) as r:
            return " ".join(html.unescape(re.sub("<[^>]+>", " ", r.read().decode())).split())

    rows, commits = [], []
    for n, run, trigger in [(572, 50648658067, "synchronize"), (573, 50655160299, "opened")]:
        pr = api(f"pulls/{n}")
        events = api(f"issues/{n}/timeline?per_page=100")
        merges = [e for e in events if e["event"] == "merged"]
        changes = [e for e in events if e["event"] == "base_ref_changed"]
        if (len(events) >= 100 or len(merges) != 1 or len(changes) != int(n == 572)
                or merges[0]["created_at"] != pr["merged_at"]
                or merges[0]["commit_id"] != pr["merge_commit_sha"]):
            raise ValueError("Расхождение событий слияния")
        if changes and "changed the base branch from integration/deep-space-nine to main" not in page(f"pull/{n}"):
            raise ValueError("Нет подтверждения прежней цели")
        if f"{trigger} #{n} " not in page(f"actions/runs/{run}"):
            raise ValueError("Нет ссылки проверки на запрос")
        path = f"actions/runs/{run}/attempts/1"
        ci = api(path)
        jobs = api(path + "/jobs?per_page=100")
        head = pr["head"]["sha"]
        if (ci["head_sha"] != head or ci["run_attempt"] != 1 or ci["event"] != "pull_request"
                or ci["conclusion"] != "success" or jobs["total_count"] != len(jobs["jobs"])
                or not all(j["conclusion"] == "success" and j["head_sha"] == head
                           and j["run_id"] == run and j["run_attempt"] == 1 for j in jobs["jobs"])):
            raise ValueError("Расхождение записей проверки")
        commit = api("git/commits/" + pr["merge_commit_sha"])
        if [p["sha"] for p in commit["parents"]] != [pr["base"]["sha"], head]:
            raise ValueError("Не совпадают родители слияния")
        commits.append(commit)
        rows.append({
            "opened": pr["created_at"], "ci_start": ci["created_at"],
            "successful_jobs": len(jobs["jobs"]),
            "last_job": max(j["completed_at"] for j in jobs["jobs"]),
            "change": changes[0]["created_at"] if changes else None,
            "merged": pr["merged_at"], "original": "integration" if changes else pr["base"]["ref"],
            "final": pr["base"]["ref"],
        })
    first, second = commits
    before = api("git/commits/" + first["parents"][0]["sha"])
    return {"merges": rows, "consecutive": first["sha"] == second["parents"][0]["sha"],
            "tree_restored": before["tree"]["sha"] == second["tree"]["sha"] != first["tree"]["sha"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if parser.parse_args().live and fetch_live() != data:
        raise SystemExit("Записи источника разошлись с сохранёнными величинами")
    print(json.dumps(verify(data), indent=2))
