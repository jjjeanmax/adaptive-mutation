"""381. Bounds from two frozen IAM-UEBA v1 summaries. No event replay.

Assume the extraction semantics of external168.py and capture375.py/score375.py,
stable tokens and a common, canonical timestamp per second. Counts concern
logged events, not distinct tasks, live permissions, delivered messages or
attacks. A provisioning API operation need not be an autonomous decision.
"""
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
SHA = "946d31b5398f9e48d217614c012e97205c3924def62cf93d82a69796c2162576"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def bounds(old, new):
    meta, cross, groups = new["metadata"], new["crossings"], new["by"]
    total, avail, missing = (groups["full/" + k] for k in ("all", "available", "unavailable"))
    provision, intervals = old["provision"], old["session_intervals"]
    for fields in (total, avail, missing, cross, provision, intervals, meta["sources"],
                   meta["actions"], meta["omitted"]):
        require(all(type(v) is int and v >= 0 for v in fields.values()), "invalid count")
    require(old["sha256"] == meta["sha256"] == new["seal"]["source"] == SHA
            and old["sources"] == meta["sources"]
            and old["rows"] == meta["total"] == sum(meta["actions"].values())
            == sum(meta["sources"].values()), "different event populations")
    # 375 discards missing sessions and invalid actors. No keyed row was discarded.
    require(meta["total"] - meta["omitted"]["no_session"] == meta["used"]
            == new["seal"]["n"] == cross["observations"] == cross["logins"] + total["n"]
            and meta["omitted"].get("no_user", 0) == 0, "missing keyed rows")
    require(avail["n"] == cross["visible_open"] and total["n"] == avail["n"] + missing["n"]
            and max(avail["actors"], missing["actors"]) <= total["actors"]
            <= avail["actors"] + missing["actors"], "coverage partition")

    # intervals() counts ALL log_in rows, including those with a target. Each
    # resolved SID has one actor and exactly one login. The three exceptional
    # SIDs have two logins in total. repeat_same witnesses BOTH on one SID,
    # for the same actor: an earlier opening and another log_in while seen.
    # The latter may have a target. No SID can put two actors in 'available'.
    sessions = old["sessions"]
    exceptional = intervals["actor_or_start_unresolved"]
    regular = sum(intervals.get(k, 0) for k in ("positive_span", "same_second",
                  "reversed", "multiple_self_closures", "no_self_closure"))
    require(sessions == meta["sessions"] == regular + exceptional
            and cross["logins"] == meta["actions"]["log_in"]
            and exceptional == 3 and cross["logins"] - regular == 2
            and cross["repeat_same"] == 1, "login multiplicity changed")

    # Only a log_in with empty target opens a key in 375. For a missing key,
    # a previous opening implies a later observed closure. Subtract the union
    # bound for closed keys and openings in the current second. Either count
    # can overstate the exclusions. Do not infer absence of all login records.
    require(cross["concurrent_login_id"] <= cross["concurrent_login_actor"]
            == groups["full/same_second"]["n"], "bad simultaneous counts")
    no_open = missing["n"] - cross["after_end"] - cross["concurrent_login_id"]

    # audit() supplies one create and at least one grant on the same actor,
    # SID, channel and target per distinct subject. Select just one such grant.
    # All selected pairs share two SIDs. For every other available actor at
    # least one available row necessarily falls outside the selected pairs.
    subjects, sids = provision["unique"], provision["sessions"]
    require(subjects == provision["creates"] == provision["has_assignment"]
            == provision["all_assignments_same_second"] == provision["first_assignment_same_second"]
            and provision["same_actor_session_second"] == provision["same_second"] == 0
            and sids == 2 and 2 * subjects <= meta["sources"]["provisioning_api"],
            "provisioning pairs changed")
    at_most_available = avail["n"] - max(0, avail["actors"] - sids)
    paired = 2 * subjects - at_most_available
    # Each first observed second costs at most one pair per (actor,SID)
    # because distinct creations never tie. Later pairs have a strictly
    # earlier witness even within the missing subset, always provisioning_api.
    earlier = paired - 2 * missing["actors"] * sids
    require(0 <= earlier <= paired <= missing["n"] and 0 <= no_open <= missing["n"],
            "inconsistent bounds")
    both = avail["actors"] + missing["actors"] - total["actors"]
    return dict(unavailable=missing["n"], sids_without_any_login=exceptional - 1,
                actors_in_both=both, actors_only_unavailable=missing["actors"] - both,
                no_targetless_open_through_second_min=no_open,
                provisioning_rows_min=paired, provisioning_subjects_min=(paired + 1) // 2,
                earlier_actor_sid_channel_min=earlier,
                earlier_and_no_targetless_open_min=max(0, earlier + no_open - missing["n"]))


if __name__ == "__main__":
    result = bounds(*(json.loads((HERE / name).read_bytes())
                      for name in ("external168.json", "results375.json")))
    print(json.dumps(result, indent=2))
