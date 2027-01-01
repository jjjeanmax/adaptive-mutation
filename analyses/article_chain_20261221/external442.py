"""Recalculate the timing and association examples in EXTERNAL442.md offline.

Only published times and within-case equivalence classes are used. No service,
session or person identifiers are needed. No state labels are inferred.
"""
from argparse import ArgumentParser
import json
from pathlib import Path


def seconds(clock):
    h, m, s = map(int, clock.split(":"))
    return (h * 60 + m) * 60 + s


def mail():
    # OdieSec, The Entry, first cluster, first Exchange event and summary.
    established, browser, access = map(seconds, ("16:38:14", "16:41:06", "16:42:02"))
    return dict(established_to_mail_s=access - established,
                browser_to_mail_s=access - browser,
                same_account_normal_interactive_baseline=22)


def device():
    # Exaforce, device registration timeline, day 19, user 4.
    revoked, fresh, graph, blocked, start = map(
        seconds, ("15:42:10", "22:07:21", "22:07:44", "22:08:40", "22:09:00"))
    return dict(revoked_to_fresh_login_s=fresh - revoked,
                graph_to_blocked_other_app_s=blocked - graph,
                graph_to_published_window_start_s=start - graph,
                blocked_other_app_to_published_window_start_s=start - blocked,
                attachment_events_in_window=73, disclosed_session_groups=1)


def applications():
    # Exaforce, Caught in the Middle, adjacent sign-in and app tables.
    # A-D encode source address equality only. I = interactive, N = non-interactive.
    logins = [(seconds(t), a, k) for t, a, k in [
        ("15:43:26", "A", "I"), ("15:45:10", "B", "N"),
        ("15:45:26", "B", "I"), ("15:45:47", "B", "I"), ("15:45:48", "C", "N")]]
    apps = [(seconds(t), a, r) for t, a, r in [
        ("15:45:38", "B", "ok"), ("15:46:02", "C", "ok"),
        ("15:47:39", "C", "ok"), ("15:48:17", "C", "challenge"),
        ("15:48:41", "B", "ok"), ("15:50:52", "D", "failure"),
        ("15:51:52", "C", "ok"), ("15:52:12", "C", "ok")]]
    alert = seconds("15:46:47")

    def prior(events, status):
        return [[t - u for u, b, _ in events if a == b and u < t]
                for t, a, r in apps if r == status]

    def count(events):
        return sum(map(bool, prior(events, "ok")))

    candidates = prior(logins, "ok")
    return dict(logins=len(logins), applications=len(apps), successful=len(candidates),
                earlier_same_source=count(logins),
                candidate_counts=list(map(len, candidates)),
                nearest_gap_s=[min(c) if c else None for c in candidates],
                one_candidate=sum(len(c) == 1 for c in candidates),
                interactive_only=count([x for x in logins if x[2] == "I"]),
                remove_one_login=[count(logins[:i] + logins[i+1:]) for i in range(len(logins))],
                prior_count_challenge=len(prior(logins, "challenge")[0]),
                prior_count_failure=len(prior(logins, "failure")[0]),
                successful_before_alert_s=[alert - t for t, _, r in apps if r == "ok" and t < alert])


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Compare with the saved aggregate.")
    args = parser.parse_args()
    result = {"odiesec": mail(), "exaforce_device": device(), "exaforce_apps": applications()}
    if args.verify:
        expected = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
        if result != expected:
            raise SystemExit("external442.json differs")
        print("external442 OK")
    else:
        print(json.dumps(result, indent=2))
