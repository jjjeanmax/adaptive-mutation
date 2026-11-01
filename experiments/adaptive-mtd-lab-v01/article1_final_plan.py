#!/usr/bin/env python3
"""Read-only verifier/generator of the frozen lab01 plan; never invokes Docker/HTTP.
Run --check to validate the protocol, --output NEW_DIRECTORY to export a plan.
Existing output directories are refused. Python standard library only.
"""
from __future__ import annotations
import argparse, csv, hashlib, io, json
from pathlib import Path
from typing import Any

EXPECTED_PROTOCOL_SHA256 = "5e5bdad997762d5d52ceb054f56f9a2c280d4aca2187ce7e26ace73d031427e1"

def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def load_protocol(path: Path, *, verify_hash: bool = True) -> dict[str, Any]:
    data = path.read_bytes()
    if verify_hash and digest(data) != EXPECTED_PROTOCOL_SHA256:
        raise ValueError("Protocol bytes changed; a revised protocol needs a distinct disclosed freeze.")
    obj = json.loads(data)
    if obj.get("protocol_id") != "article1-access-control-final-1":
        raise ValueError("Unexpected protocol ID")
    if obj.get("blocks") != 30 or obj.get("planned_runs") != 240:
        raise ValueError("Expected 30 complete blocks and 240 runs")
    if obj.get("strategies") != ["cached_ip", "refresh_after_failure", "resolve_each_request", "gateway"]:
        raise ValueError("Unexpected strategies")
    if obj.get("infrastructure_conditions") != ["static", "switch"]:
        raise ValueError("Unexpected conditions")
    if obj.get("timing", {}).get("run_horizon_s") != 30.0:
        raise ValueError("Unexpected time horizon")
    return obj

def key(seed: str, block: int, tag: str) -> str:
    return digest(f"{seed}|{block:03d}|{tag}".encode("utf-8"))

def phase(seed: str, block: int, tag: str, interval: float) -> float:
    # Integer microseconds make serialization portable and keep phases < interval.
    return (int(key(seed, block, tag)[:16], 16) % round(interval*1_000_000))/1_000_000

def make_plan(p: dict[str, Any]) -> list[dict[str, Any]]:
    seed = p["randomization"]["seed"]
    plan = []
    for block in range(1, p["blocks"]+1):
        conditions = [(s, m) for s in p["strategies"] for m in p["infrastructure_conditions"]]
        conditions.sort(key=lambda sm: key(seed, block, "/".join(sm)))
        for order, (strategy, mode) in enumerate(conditions, 1):
            plan.append({
                "run_order":len(plan)+1, "block":block, "within_block_order":order,
                "run_id":f"a1-final-b{block:03d}-{strategy}-{mode}",
                "strategy":strategy, "mode":mode,
                "probe_phase_s":phase(seed, block, "probe", .5),
                "legitimate_phase_s":phase(seed, block, "legitimate", .5),
                "run_horizon_s":30.0,"reference_event_s":10.0,
                "actual_network_switch":mode=="switch",
                "slots_per_client":60,"post_slots_per_client":40,
            })
    return plan

def validate_plan(plan: list[dict[str, Any]], p: dict[str, Any]) -> None:
    if len(plan)!=p["planned_runs"] or len({r["run_id"] for r in plan})!=len(plan):
        raise ValueError("Incomplete or duplicate plan")
    expected = {(s,m) for s in p["strategies"] for m in p["infrastructure_conditions"]}
    for b in range(1,p["blocks"]+1):
        rows=[r for r in plan if r["block"]==b]
        if len(rows)!=8 or {(r['strategy'],r['mode']) for r in rows}!=expected:
            raise ValueError(f"Incomplete block {b}")
        for k in ('probe_phase_s','legitimate_phase_s'):
            if len({r[k] for r in rows})!=1 or not 0<=rows[0][k]<.5:
                raise ValueError(f"Invalid paired phase in block {b}")
            times=[rows[0][k]+i*.5 for i in range(60)]
            if sum(10<=t<30 for t in times)!=40:
                raise ValueError("Incorrect post-window denominator")

def encode_plan(plan: list[dict[str, Any]]) -> bytes:
    return (json.dumps(plan,ensure_ascii=False,indent=2)+'\n').encode('utf-8')

def main(argv: list[str]|None=None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol',type=Path,default=Path(__file__).with_name('ARTICLE1_FINAL_PROTOCOL.json'))
    parser.add_argument('--check',action='store_true',help='Validate and print the frozen plan summary; no network execution')
    parser.add_argument('--output',type=Path,help='Export to a NEW directory; never overwrite')
    args=parser.parse_args(argv)
    try:
        p=load_protocol(args.protocol);plan=make_plan(p);validate_plan(plan,p)
        encoded=encode_plan(plan)
        if args.output is not None:
            args.output.mkdir(parents=False,exist_ok=False)
            (args.output/'plan.json').write_bytes(encoded)
            (args.output/'protocol.json').write_bytes(args.protocol.read_bytes())
            with (args.output/'plan.csv').open('w',encoding='utf-8',newline='') as f:
                w=csv.DictWriter(f,fieldnames=list(plan[0]));w.writeheader();w.writerows(plan)
            manifest={n:digest((args.output/n).read_bytes()) for n in ('plan.json','plan.csv','protocol.json')}
            (args.output/'sha256.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
        print(json.dumps({'protocol':p['protocol_id'],'blocks':p['blocks'],'planned_runs':len(plan),
            'protocol_sha256':digest(args.protocol.read_bytes()),'plan_sha256':digest(encoded),
            'new_network_experiments_started':False,'implementation_status':p['implementation_status']},ensure_ascii=False,indent=2))
        return 0
    except (OSError,ValueError,KeyError,TypeError) as e:
        print(f'STOP: {e}');return 2

if __name__=='__main__':
    raise SystemExit(main())
