"""Offline consistency checks for the 375 and 375A aggregates.

No primary rows, network requests, or imports of prediction code. Hashes of
files inspected after collection detect drift, not chronological precedence.
The sealed per-row digests cannot be recomputed from these aggregates.
"""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
VIEWS = ("full", "no_end", "loss")
METHODS = ("latest", "latest_open", "unique_open", "compatible")
OUTCOMES = ("correct", "wrong", "unknown")
MODELS = ("M", "R", "R_clean", "M_valid", "M_class")
# From the pre-score seal f9754e14. The source and reference are distinct.
FROZEN = dict(program="f15d09d60496b4b28e57858234136eba30d1e41a",
              source="946d31b5398f9e48d217614c012e97205c3924def62cf93d82a69796c2162576",
              reference="268a0b22c2128df881f6634a8ffc9a334e5f364716bfa95f00607a16e312203c",
              predictions="0dbe61f79310d29cd364ed31888584467335499108119a7f6e56fa8f57028237",
              n=648041)


def require(ok, *info):
    if not ok:
        raise ValueError(info)


def no_duplicates(pairs):
    d = dict(pairs)
    require(len(pairs) == len(d), "duplicate JSON key")
    return d


def read(name):
    return json.loads((HERE / (name+".json")).read_text("utf8"), object_pairs_hook=no_duplicates)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def check_programs():
    # Normalized line endings. Protect the time boundary, prior-only masks,
    # observation losses, 374 smoothing, ten ECE bins and 1/20,19/20 cutoffs.
    pins = {
        HERE/"PLAN375.md": "b73c17de3912ebd33700debbc59685c44eb8c874962979e5283b4b55f248083d",
        HERE/"capture375.py": "a68b08febabaaad14ca79c2c53e5a89c3460d254992fac0dca6b726f0857fc93",
        HERE/"score375.py": "75dd5c33a71b6b22f5ba85576bb20ddc8177f4aa5c785007accd64efcc657196",
        LAB/"phase_session_history375.py": "44c0c67a2a3ab9205634c4a71546fb3d7b01319e7224e0a253da7f7d67c6083a",
        HERE/"capture374.py": "6aedf13558e33113da0496631f82d9f1e012907338d34fa4918145aaf733af59",
        HERE/"score374.py": "a0271a677f55aff7d4667501034c3baea2652dab6f34c3e4b57d90a9ac5661db",
        HERE/"status375.py": "b6dc8b0913c2dfed274d83d2829c3de68c8735a05600b0486a7889d08070c6c9",
        HERE/"fallback375.py": "e277043b54d36877b54946cbf7f2702c33e2f71bcd80a1766678eedf3d3c1156",
        LAB/"workflow_phase_link_public/secalertbench/audit.py":
            "2dfeb98f4994ae753e05b635dd5e2729d6ba5db5cf3e368df61025c384c2f383",
    }
    for p, expected in pins.items():
        require(hashlib.sha256(p.read_text("utf8").encode()).hexdigest() == expected, p.name)


def counts(d):
    require(all(type(v) is int and v >= 0 for v in d.values()), "invalid count")


def passes(n, correct, wrong):
    return n > 0 and 5*correct >= 4*n and 20*wrong <= n


def iam(result):
    seal = read("seal375")
    require(result["seal"] == seal == FROZEN, "IAM seal")
    m, c, table = result["metadata"], result["crossings"], result["by"]
    a, o = m["actions"], Counter(m["omitted"])
    for d in (a, o, c, m["sources"]):
        counts(d)
    require(m["sha256"] == seal["source"], "source stamp")
    require(m["sources"] == dict(admin_console=1058, login_portal=152971, provisioning_api=546290,
                                 service_api=15000, system_jobs=1468953), "sources")
    require(sum(a.values()) == m["total"] == sum(m["sources"].values()) == 2184272 and
            len(a) == 34, "source coverage")
    require(m["total"]-o["no_session"]-o["no_user"] == m["used"] ==
            c["observations"] == seal["n"], "omissions")
    require(o["detail_exceed_failed_password_limit"] == a["exceed_failed_password_limit"]
            and not o["no_user"], "failed login linkage")
    require(c["logins"] == a["log_in"]-o["detail_log_in"] and
            c["logins"] >= c["login_prior_active"] >= c["login_prior_different"] and
            c["login_prior_active"]-c["login_prior_different"] <= c["repeat_same"], "logins")
    require(c["after_end"] == sum(c.get("after_end_"+name, 0) for name in a) and
            c["after_end_next_second"] <= c["after_end"] and
            c["distinct_ends_followed"] <= min(c["end_keys"], c["after_end"]), "later events")
    require(c["concurrent_login_id"] <= c["concurrent_login_actor"] <=
            c["same_actor_second"] <= m["used"], "ties")
    require(0 < m["actors"] <= m["used"] and 0 < m["sessions"] <= m["total"], "identities")
    sizes = dict(all=m["used"]-c["logins"], same_second=c["concurrent_login_actor"],
                 available=c["visible_open"], across_channel=c["different_channel"],
                 context_warning=a["flag_session_mismatch"]-o["detail_flag_session_mismatch"],
                 exit=a["log_out"]+a["close_session"]-c["targeted_close"]-
                      o["detail_log_out"]-o["detail_close_session"])
    require(sizes["exit"] >= c["end_keys"]+c["simultaneous_open_end"], "exit multiplicity")
    parts = (("all", "early", "late"), ("all", "exit", "other"),
             ("all", "available", "unavailable"), ("multiple", "early_multiple", "late_multiple"))
    tags = set(sizes).union(*(set(p) for p in parts))
    require(set(table) == {v+"/"+t for v in VIEWS for t in tags}, "cohort keys")
    fields = {k+"_"+s for k in METHODS for s in OUTCOMES} | {"multiple", "n", "actors"}
    gains = []
    for view in VIEWS:
        groups = {t: Counter(table[view+"/"+t]) for t in tags}
        for tag, row in groups.items():
            counts(row)
            require(row.keys() <= fields and row["multiple"] <= row["n"] and
                    0 < row["actors"] <= min(m["actors"], row["n"]), view, tag, "size")
            ref = table["full/"+tag]
            require((row["n"], row["actors"]) == (ref["n"], ref["actors"]) and
                    row["n"] == sizes.get(tag, ref["n"]), "shared denominator", tag)
            for method in METHODS:
                require(sum(row[method+"_"+z] for z in OUTCOMES) == row["n"],
                        view, tag, method, "outcome partition")
            require(row["unique_open_unknown"] >= row["multiple"], view, tag, "unique")
            if view == "no_end":
                require(all(row["latest_open_"+z] == row["latest_"+z] for z in OUTCOMES),
                        view, tag, "no closures")
        for parent, left, right in parts:
            p, l, r = groups[parent], groups[left], groups[right]
            require(all(p[k] == l[k]+r[k] for k in fields-{"actors"}) and
                    max(l["actors"], r["actors"]) <= p["actors"] <= l["actors"]+r["actors"],
                    view, parent, left, right)
        subgroups = (("across_channel", "available"), ("context_warning", "other"),
                     ("multiple", "all"), ("early_multiple", "early"), ("late_multiple", "late"),
                     ("same_second", "all"))
        for tag, parent in subgroups:
            require(groups[tag] <= groups[parent], view, tag, "subgroup")
        for parent, sub in (("all","multiple"),("early","early_multiple"),("late","late_multiple")):
            require(groups[sub]["n"] == table["full/"+parent]["multiple"],
                    "multiple is defined in the full view only")
        require(groups["context_warning"]["compatible_unknown"] == sizes["context_warning"],
                "warning can never prove a match")
        if view == "full":
            require(all(groups["unavailable"][k+"_correct"] == 0 for k in METHODS[1:]),
                    "cannot identify unobserved openings")
        for k in METHODS:
            qualified = [g for g, row in groups.items()
                         if passes(row["n"],row[k+"_correct"],row[k+"_wrong"])]
            if {"early","late","multiple","early_multiple","late_multiple"} <= set(qualified):
                gains.append((view,k))
    require(not gains, "unexpected IAM acceptance", gains)
    return sizes["all"]


def close(a, b):
    return math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-13)


def model(s, n, pos):
    for metric in ("brier", "macro_brier", "ece"):
        require(0 <= s[metric] <= 1, "probability score", metric)
    for name, amount in (("positive",pos), ("negative",n-pos)):
        row = s[name]
        counts(row)
        require(set(row) == {"n","forced","exact","excluded","ambiguous"} and
                row["exact"]+row["excluded"]+row["ambiguous"] == row["n"] == amount and
                row["exact"] <= row["forced"] <= amount-row["excluded"], name, "strict counts")
    # Strictly wrong decisions have squared error >= .95^2; all other
    # incorrectly forced labels have squared error >= .5^2.
    forced = sum(s[g]["forced"] for g in ("negative","positive"))
    wrong = sum(s[g]["excluded"] for g in ("negative","positive"))
    require((n-forced-wrong)*.25 + wrong*.95**2 <= s["brier"]*n+1e-10, "Brier lower bound")


def bins(s, n, pos):
    rows = s["bins"]
    require(len(rows) == 10 and sum(r[0] for r in rows) == n and
            sum(r[1] for r in rows) == pos, "calibration totals")
    for j,(count, positives, psum) in enumerate(rows):
        require(type(count) is int and type(positives) is int and 0 <= positives <= count and
                j*count-1e-8 <= psum*10 <= (j+1)*count+1e-8, "calibration bin", j)
    require(close(math.fsum(abs(a-b) for _,a,b in rows)/n, s["ece"]), "ten-bin ECE")
    require(sum(a for _,a,_ in rows[5:]) == s["positive"]["forced"] and
            sum(m-a for m,a,_ in rows[:5]) == s["negative"]["forced"], "0.5 rule")
    for i, good, bad in ((0,"negative","positive"),(9,"positive","negative")):
        m,a,_ = rows[i]
        require(s[good]["exact"] <= (m-a if i==0 else a) and
                s[bad]["excluded"] <= (a if i==0 else m-a), "strict-tail bounds", i)


def combine(s, first, second):
    for c in ("negative", "positive"):
        require(Counter(s[c]) == Counter(first[c])+Counter(second[c]), c, "status partition")
    def total(row):
        return row["negative"]["n"]+row["positive"]["n"]
    require(close(total(s)*s["brier"], total(first)*first["brier"]+
                  total(second)*second["brier"]), "pooled Brier")
    # ECE is not additive. Triangle bounds are necessary for the same bins.
    a,b = (total(r)*r["ece"] for r in (first,second))
    require(abs(a-b)-1e-8 <= total(s)*s["ece"] <= a+b+1e-8, "pooled ECE bounds")


def alerts(status, fallback):
    previous, seal = read("results374"),read("seal374")
    require(previous["seal"] == seal and digest(seal) ==
            "482177b8c4ad53f09d67d20aa11a33263317f3a8eb9e99f29f8bc7e05cd38086", "original 374 seal")
    require(previous["metadata"]["sha256"] == status["source_sha256"] == seal["archive"] and
            status["full_splits"] == previous["splits"] and
            digest(status["full_splits"]) == seal["split"], "374 archive or folds")
    full = status["full_crossfit"]
    require(set(full) == {"all","valid_status","invalid_status","complete"}, "status partitions")
    valid, invalid = full["valid_status"], full["invalid_status"]
    refit, main = status["complete_crossfit"], full["all"]
    require(full["complete"] == valid, "valid and complete have the same records in this archive")
    for sample, n, pos, types in ((main,8322,2496,23),(valid,7423,2251,23),
                                  (refit,7423,2251,23),(invalid,899,245,17)):
        require((sample["rows"],sample["attack"],sample["non_attack"],sample["types"])
                == (n,pos,n-pos,types) and set(sample["models"]) == set(MODELS), "stratum")
        for s in sample["models"].values():
            model(s,n,pos)
        require(sample["models"]["R"] == sample["models"]["R_clean"], "invalid-code collapse")
    for sample, splits in ((main,status["full_splits"]), (refit,status["complete_splits"])):
        require(len(splits) == sample["types"] and sum(t[0] for t in splits) == sample["rows"],
                "fold coverage")
        for test, purge, train in splits:
            require(test+train+purge == sample["rows"] and min(test,train)>0 and purge>=0,
                    "fold sizes")
    require(refit["models"]["M"] == refit["models"]["M_valid"] and
            invalid["models"]["M_class"] == invalid["models"]["M_valid"], "constant feature")
    for k in ("M","R"):
        orig = previous["models"][k]
        bins(orig,8322,2496)
        require({f:v for f,v in orig.items() if f not in ("bins","comparison")}
                == main["models"][k], "374 unchanged", k)
    for k in MODELS:
        combine(main["models"][k], valid["models"][k], invalid["models"][k])
    for s in (valid, refit):
        for metric in ("brier","macro_brier"):
            require(s["models"]["M_class"][metric] < s["models"]["M"][metric],
                    "status class comparison on complete rows", metric)
    require(status["predictions"] == fallback["used"], "post hoc predictor digest")
    f = fallback["metrics"]
    model(f,8322,2496)
    bins(f,8322,2496)
    combine(f,valid["models"]["M_class"],invalid["models"]["M"])
    require(set(fallback["types"]) == {"M","R","M_class"}, "type comparisons")
    for name,d in fallback["types"].items():
        plus,minus,ties = d["lower"],d["higher"],d["equal"]
        high,low = d["best"],d["worst"]
        require(min(plus,minus,ties)>=0 and plus+minus+ties==23 and -1<=low<0<high<=1 and
                plus>0 and minus>0, "type partition",name)
        net = (main["models"][name]["macro_brier"]-f["macro_brier"])*23
        require(high+minus*low-1e-10 <= net <= low+plus*high+1e-10, "macro bounds",name)
    require(all(not passes(p["n"],p["exact"],p["excluded"]) for p in
                [s["positive"] for s in [*main["models"].values(),f]]), "attack acceptance")


def main():
    check_programs()
    require(passes(20,16,1) and not passes(20,15,0) and not passes(19,16,1), "80/5 boundaries")
    r, s, f = read("results375"),read("status375"),read("fallback375")
    n = iam(r)
    alerts(s,f)
    # Post-collection fingerprints, distinct from the original prediction seal.
    for obj, pin in (
        (r, "0233d33826fd4f82d6ac54c72693c10630fad04e514105666b28d22b69be552f"),
        (s, "02111f62db8e1bc86bde6e68b38346e850d0a34d156da2a87568463ff49d04a9"),
        (f, "c92013541b93d6c7bfd66ba798710cb9bbdd8dddeea6f01fde2b7db453eb4351"),
    ):
        require(digest(obj) == pin, "aggregate changed after inspection")
    print("IAM: 39 strata, 4 rules,", n, "non-login rows. No rule passes both periods and multiplicity.")
    print("Alerts: 23 + 23 folds, 8322 and 7423 rows. Strict counts, Brier and fallback ECE consistent.")
    print("Seals and reviewed sources match. No raw-data replay or independent phase labels.")


if __name__ == "__main__":
    main()
