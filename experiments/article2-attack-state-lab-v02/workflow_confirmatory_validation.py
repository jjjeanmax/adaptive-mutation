"""Confirmatory inference for a prespecified, independently replicated two-task profile.

The six estimands weight campaigns equally. The seed, study roster, model, input
profile and sampling contract must be sealed before TEST acquisition. A campaign
contributes at most one observation to each endpoint. Roster and rows use opaque
campaign/session/tick identifiers; scores never affect sampling. See the protocol.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import numpy as np
from scipy.stats import beta


CODES = ("A", "B")
MEASURES = ("accuracy", "recall", "absent_session_fp")
N_TARGET = 4400
ALPHA = 0.05
N_ENDPOINTS = len(CODES) * len(MEASURES)


def exact_interval(k, n):
    if type(k) is not int or type(n) is not int or not 0 <= k <= n or n == 0:
        raise ValueError("Expected integer 0 <= successes <= trials and at least one trial")
    tail = ALPHA / (2 * N_ENDPOINTS)
    lo = float(beta.ppf(tail, k, n-k+1)) if k else 0.0
    hi = float(beta.isf(tail, k+1, n-k)) if k < n else 1.0
    return lo, hi


def width_bound(n):
    if type(n) is not int or n < 1:
        raise ValueError("Positive integer sample size required")
    k = np.arange(n+1)
    tail = ALPHA / (2*N_ENDPOINTS)
    high = np.ones(n+1)
    high[:-1] = beta.isf(tail, k[:-1]+1, n-k[:-1])
    # Symmetry about 1/2 gives the same worst-case lower deviation.
    return float(np.max(high-k/n))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def unique_strings(values, what):
    if not isinstance(values, list) or not values or any(type(v) is not str or not v for v in values):
        raise ValueError("Expected a nonempty list of IDs: " + what)
    if len(set(values)) != len(values):
        raise ValueError("Duplicate ID: " + what)
    return set(values)


def chosen(candidates, seed, campaign, code, measure):
    def rank(candidate):
        word = json.dumps([seed,campaign,code,measure,candidate],separators=(",",":")).encode()
        return sha256(word).digest(), candidate
    return min(candidates, key=rank)


def binary_or_unknown(value):
    return value is None or (type(value) is int and value in (0,1))


def defined_codes(values):
    return isinstance(values,dict) and set(values)==set(CODES) and all(binary_or_unknown(v) for v in values.values())


def summarize_campaign(plan, item, seed):
    cid = plan["id"]
    if item["campaign_id"] != cid:
        raise ValueError("Data and campaign identity differ")
    sessions = plan["sessions"]
    if not isinstance(sessions,list):
        raise ValueError("Invalid session roster")
    sids = unique_strings([s["id"] for s in sessions],"sessions")
    ticks = {}
    for session in sessions:
        sid = session["id"]
        ticks[sid] = unique_strings(session["ticks"],"ticks")
    expected = {(sid,t) for sid in sids for t in ticks[sid]}
    rows = item["ticks"]
    by_id = {(row["session"],row["tick"]): row for row in rows}
    if len(rows) != len(by_id) or set(by_id) != expected:
        raise ValueError("Every registered tick must occur once, including refusals")
    for row in rows:
        if not defined_codes(row["truth"]) or not defined_codes(row["decision"]):
            raise ValueError("Expected two code values in {0, 1, null}")
    absent = item["absence_confirmed"]
    if set(absent) != sids or not all(defined_codes(v) for v in absent.values()):
        raise ValueError("Expected independent per-session absence verification")
    scores = {}
    diagnostics = {}
    for code in CODES:
        known = [key for key, row in by_id.items() if row["truth"][code] is not None]
        positives = [key for key in known if by_id[key]["truth"][code] == 1]
        negatives = [sid for sid in sids if absent[sid][code] == 1]
        if any(sid in negatives for sid,t in positives):
            raise ValueError("Positive truth in a confirmed absent session")
        for measure, candidates in zip(MEASURES,(known,positives,negatives)):
            endpoint = code + "." + measure
            scores[endpoint] = None
            if not candidates:
                continue
            unit = chosen(candidates,seed,cid,code,measure)
            if measure == "absent_session_fp":
                value = any(by_id[unit,t]["decision"][code] == 1 for t in ticks[unit])
            else:
                row = by_id[unit]
                value = row["truth"][code] == row["decision"][code]
            scores[endpoint] = int(value)
        diagnostics[code] = {"registered_ticks":len(rows),"unknown_truth":len(rows)-len(known),
                             "refusals_known":sum(by_id[k]["decision"][code] is None for k in known)}
    return scores, diagnostics


def score_study(roster, records):
    seed = roster["selection_seed"]
    if type(seed) is not str or not seed or roster["schema"]!="w-independent-campaigns-v1":
        raise ValueError("Expected a registered selection seed and roster schema")
    if not isinstance(roster["model_sha256"],str) or len(bytes.fromhex(roster["model_sha256"])) != 32:
        raise ValueError("Invalid frozen model SHA-256")
    plans = {p["id"]:p for p in roster["campaigns"]}
    unique_strings([p["id"] for p in roster["campaigns"]],"campaigns")
    unique_strings([p["independent_unit_id"] for p in roster["campaigns"]],"independent units")
    seen = set()
    counts = {code+"."+metric:Counter() for code in CODES for metric in MEASURES}
    totals = {code:Counter() for code in CODES}
    for item in records:
        cid = item["campaign_id"]
        if cid not in plans or cid in seen or item["model_sha256"] != roster["model_sha256"]:
            raise ValueError("Unexpected/duplicate campaign or model mismatch")
        seen.add(cid)
        scores, diagnostics = summarize_campaign(plans[cid],item,seed)
        for key, value in scores.items():
            counts[key][value] += 1
        for code in CODES:
            totals[code].update(diagnostics[code])
    if seen != set(plans):
        raise ValueError("Missing registered campaign; cannot score as a completed study")
    result = {}
    for endpoint,counter in counts.items():
        good = counter[1]
        n = counter[0] + good
        interval = exact_interval(good,n) if n else None
        radius = max(good/n-interval[0],interval[1]-good/n) if n else None
        result[endpoint] = {"numerator":good,"denominator":n,"no_eligible_unit":counter[None],
                            "estimate": good/n if n else None,"simultaneous_95_interval":interval,
                            "maximum_deviation":radius,"precision_met":radius is not None and radius<=.02}
    strong = all(result[c+".recall"]["denominator"] and result[c+".recall"]["simultaneous_95_interval"][0]>=.90
                 and result[c+".absent_session_fp"]["denominator"] and result[c+".absent_session_fp"]["simultaneous_95_interval"][1]<=.05
                 for c in CODES)
    return {"registered_campaigns":len(seen),"endpoints":result,"all_tick_diagnostics":totals,
            "formal_count_met":all(r["denominator"]>=N_TARGET for r in result.values()),
            "all_six_precision_met":all(r["precision_met"] for r in result.values()),
            "recall_and_fp_bounds_met":bool(strong)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action",required=True)
    size = sub.add_parser("design")
    size.add_argument("--n",type=int,default=N_TARGET)
    score = sub.add_parser("score")
    score.add_argument("roster",type=Path)
    score.add_argument("records",type=Path,help="JSONL; one complete campaign per line")
    score.add_argument("--roster-sha256",required=True,help="Digest retained before TEST collection")
    args = parser.parse_args()
    if args.action == "design":
        result = {"binary_endpoints":N_ENDPOINTS,"family_confidence":1-ALPHA,"n_per_denominator":args.n,
                  "worst_absolute_deviation":width_bound(args.n),"scope":"independent units within specified environment"}
    else:
        if digest(args.roster)!=args.roster_sha256:
            raise ValueError("Roster digest differs from the preregistered digest")
        with args.records.open(encoding="utf-8") as handle:
            result = score_study(json.loads(args.roster.read_bytes()), (json.loads(line) for line in handle if line.strip()))
    print(json.dumps(result,indent=2,allow_nan=False))


if __name__=="__main__":
    main()
