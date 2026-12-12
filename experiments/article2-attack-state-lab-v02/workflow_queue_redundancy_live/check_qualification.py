"""Recount independently received sustained-CLI messages and check code identities."""
import gzip
import hashlib
import json
from pathlib import Path

import check_continuous

HERE=Path(__file__).resolve().parent


def main():
    digest=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    reg=json.loads((HERE/"continuous-registration.json").read_bytes())
    assert digest(HERE/"registration.json")==reg["parent_registration_sha256"]
    assert all(digest(HERE/name)==value for name,value in reg["files_sha256"].items())
    source=HERE/"measured/cli.json.gz"
    assert digest(source)=="0cc20b0ee073ad844bb3763f52a895deb15dbd6eadf1767c8640017ca07293d0"
    with gzip.open(source,"rb") as f:
        raw=json.load(f)
    assert all(reg["files_sha256"][n]==h for n,h in raw["hashes"].items())
    for mode in ("primary","dual"):
        rows=[e for e in raw["events"] if e[0]==mode]
        assert [e[1] for e in rows]==list(range(1,len(rows)+1))
        assert all(e[2]>=0 for e in rows) and len(rows)>=367
        assert all(r[3] is not None for r in rows[:351])
        assert any(r[3] is None and r[4]["B"] for r in rows[351:])
        tally={"n":len(rows),"after_350":len(rows)-350,"fresh":sum(e[3] is None for e in rows),
               "late_at_outer_consumer":sum(e[2]>15_000_000 for e in rows),"max_arrival_lag_ns":max(e[2] for e in rows)}
        assert tally==raw["technical"][mode]
    check_continuous.main()
    print("Physical CLI receiver verified:",raw["technical"])


if __name__=="__main__":
    main()
