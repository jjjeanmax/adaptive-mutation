"""Identify the recoverable share of the 80/5 gap at the existing output instants."""
from collections import Counter
import json
from pathlib import Path


def summarize():
    here=Path(__file__).resolve().parent
    data=json.loads((here/"results370.json").read_text("utf8"))
    if data["seal"]!=json.loads((here/"seal370.json").read_text("utf8")):
        raise ValueError("unmatched series")
    groups=data["monitor"]["groups"]
    for variant in ("guarded","guarded_loss"):
        for speed in ("fast","slow","pooled"):
            totals=Counter()
            for phase in range(6):
                d=Counter()
                for v in ("fast","slow") if speed=="pooled" else [speed]:
                    d.update(groups[f"{v}/{variant}/first/q{phase}"])
                n=d["n"]
                need=(4*n+4)//5
                goal=max(0,need-d["strict"])
                possible=d["possible_strict"]
                if not 0<=d["strict"]<=possible<=n:
                    raise ValueError("clock bound")
                row=dict(n=n,strict=d["strict"],ceiling=possible,need=need,
                         to_recover=goal,require_other_time=max(0,need-possible),
                         errors=d["excluded"],budget=n//20)
                print(variant,speed,phase,*row.values())
                totals.update(row)
            print("sum",*totals.values())


if __name__=="__main__":
    summarize()
