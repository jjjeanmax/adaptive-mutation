import sys, zipfile, gzip, json, re
from collections import Counter
lab = sys.argv[1]
A = {"r01": ("evidence_20261213.zip", "data/"), "r02": ("r02/evidence_r02_20261213.zip", "data/"),
     "r03": ("r03/evidence_r03_20261213.zip", "data/"), "r04": ("r04/evidence_r04_20261213.zip", "data/"),
     "r05": ("r05/evidence_r05_20261214.zip", "r05/data/"), "r06": ("r06/evidence_r06_20261214.zip", "r06/data/"),
     "r07": ("r07/evidence_r07_20261214.zip", "r07/data/"), "r08": ("r08/evidence.zip", "data/")}
P = re.compile(r"(?:cycle(\d\d)/)?(pilot|calibration|qualification|evaluation)/episode-(\d+)\.json\.gz$")
for s,(a,pre) in A.items():
    z = zipfile.ZipFile(lab+"/"+a)
    names = [n for n in z.namelist() if n.startswith(pre) and P.search(n)]
    keys = Counter(); pk = Counter(); errs = Counter(); probe = Counter()
    for n in names:
        r = json.loads(gzip.decompress(z.read(n)))
        keys.update(r.keys())
        p = r.get("probe") or {}
        pk.update(p.keys())
        st = P.search(n).group(2)
        ch = r["action"] != "a0"
        for o in r["operations"]:
            if not o["success"]:
                errs[(ch, o.get("status"), str(o.get("error"))[:40], o["index"] >= 40)] += 1
        if st == "evaluation":
            probe[(ch, p.get("old_success"), p.get("new_success"), r.get("expected_old_information_invalid"))] += 1
    print(s, len(names), "probe keys:", dict(pk))
    print("  top-level missing in some:", [k for k,v in keys.items() if v != len(names)][:20])
    print("  errors:", errs.most_common(8))
    print("  eval probe (changed, old_ok, new_ok, expected_invalid):", dict(probe))
