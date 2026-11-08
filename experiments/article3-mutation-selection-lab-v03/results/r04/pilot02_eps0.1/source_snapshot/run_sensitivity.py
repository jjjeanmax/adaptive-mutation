"""Registered supplemental cadence check, separate from the initial pilot.

This analysis was designed after viewing the 0.1 s engineering pilot. The grid
is declared before collecting these new observations; it does not replace the
initial outcome or select a more favorable main-series deadline.
"""
import argparse
import json
import math
from pathlib import Path
import random
import shutil
import time

from run_pilot import CASES, digest, run_episode, source_hashes, write_json


def collect(base, output):
    if (output/"sensitivity_protocol.json").exists():
        raise RuntimeError("Refusing to replace a supplemental registration")
    original=json.loads((base/"pilot_parameters.json").read_text())
    rules={"scope":"supplemental_cadence_sensitivity", "designed_after_initial_pilot":True,
           "created_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
           "base_freeze_sha256":digest(base/"collection_freeze.json"),
           "interval_grid_s":[0.15,0.20],"reference_interval_s":0.10,
           "grid_rationale":"increase nominal spacing by 50% and 100%, spanning a twofold range including reference; finite sensitivity grid, not optimized values",
           "cases":["endpoint_cached","binding_cached","endpoint_refresh_each"],
           "policies":["P0","PE","PS","PI"],"blocks_per_new_interval":1,
           "design_rationale":"crossed relevant and irrelevant actions plus fixed/no-action controls; Prule omitted because structural equivalence has been established on this catalogue",
           "fixed":["8 successful POSTs","same access rights","same actuator contracts","0.4s prefix base","4s minimum planned post observation",f"{original['timeout_s']}s timeout from base calibration"],
           "outcomes":["extra operations vs static","goal time with censoring","goal attainment","legitimate failures","schedule lag"],
           "interpretation":"descriptive sensitivity only; no population intervals, no confirmatory comparison, no pooling with initial 60 episodes"}
    write_json(output/"sensitivity_protocol.json",rules)
    for interval in rules["interval_grid_s"]:
        directory=output/f"interval_{round(interval*1000):03d}ms"
        params=dict(original)
        post=max(4.0,2*params["service_steps"]*interval+2*interval)
        params.update(status="supplemental_cadence_grid",interval_s=interval,
                      post_observation_s=post,total_horizon_s=params["opportunity_s"]+interval+post,
                      client_slots=math.ceil((params["opportunity_s"]+interval+post)/interval))
        params["parameter_origin"]="interval changed by registered supplemental grid; remaining calibration settings retained"
        write_json(directory/"pilot_parameters.json",params)
        shutil.copyfile(base/"calibration.json",directory/"calibration.json")
        sequence=[(i,p) for i,c in enumerate(CASES) if c["id"] in rules["cases"] for p in rules["policies"]]
        random.Random(3203).shuffle(sequence)
        freeze={"protocol":dict(rules,planned_runs=len(sequence)),"parameters":params,"sequence":sequence,
                "source_hashes":source_hashes(),"registration_sha256":digest(output/"sensitivity_protocol.json")}
        write_json(directory/"collection_freeze.json",freeze)
        for j,(i,policy) in enumerate(sequence,1):
            seed=3203+i
            run=run_episode(CASES[i],policy,0,params,seed)
            run["scope"]="supplemental_cadence_sensitivity"
            run["collection_freeze_sha256"]=digest(directory/"collection_freeze.json")
            write_json(directory/"runs"/f"{j:03d}_{CASES[i]['id']}_{policy}.json",run)
            print(json.dumps({"stage":"sensitivity_episode","interval_s":interval,"index":j,"of":len(sequence),
                              "case":CASES[i]["id"],"policy":policy,**run["outcomes"]}),flush=True)
            if run["outcomes"]["invalid_reasons"]:
                raise RuntimeError("Supplemental validity gate failed; raw data retained")
        write_json(directory/"collection_complete.json",{"expected":len(sequence),"completed":len(sequence),
                                                         "freeze_sha256":digest(directory/"collection_freeze.json")})


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--base",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    collect(args.base,args.output)
