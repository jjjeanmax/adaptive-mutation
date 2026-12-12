"""Reconcile registered ordinary tasks, physical boundary receipts and completed FD samples.

The joint audit reads the private assignment roster and all TEST outcomes. Run after
the final predictions have been sealed. It never writes models or trains a predictor.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def load(path):
    return json.loads(path.read_bytes())


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(root, prediction_pin=None):
    expected=prediction_pin or load(root/"w5-test-results.json")["predictions_sha256"]
    predfile=root/"w5-test-predictions.json"
    check(digest(predfile)==expected,"TEST predictions must already be sealed")
    predictions=load(predfile)["predictions"]
    registration = load(root / "registration.json")
    check(digest(root/"roster.json") == registration["roster_sha256"], "roster digest")
    check(registration["profile"]=="W5-linux-process-fd-position-v2","incorrect profile")
    check(set(registration["code_sha256"])=={"protocol.json","collect_fd.py","positions.py"},"registered files")
    check(digest(root/"protocol.json")==registration["protocol_sha256"],"registered protocol")
    protocol=load(root/"protocol.json")
    check(protocol["profile"]==registration["profile"],"protocol version")
    for name,pin in registration["code_sha256"].items():
        check(digest(root/name)==pin, "registration implementation digest")
    roster = load(root / "roster.json")
    counts = {}
    strata = {method:{k:{} for k in ("A","B")} for method in ("W5","descriptor_present","progress_present","always_absent")}
    seen = set()
    seen_test_ticks = set()
    check([g["group"] for g in registration["groups"]]==list(range(-1,52)),"preassigned groups")
    last_group = registration["registered_ns"]
    for group in registration["groups"]:
        part = group["split"]
        ctr = counts.setdefault(part, Counter())
        n = group["group"]
        expected_part="QUAL" if n==-1 else "TRAIN" if n<12 else "CALIBRATION" if n<20 else "POLICY" if n<32 else "TEST"
        check(part==expected_part,"split order")
        factor_cells=set()
        folder = root / ("qual" if n < 0 else f"g{n:03d}")
        source, truth, manifest = (load(folder/name) for name in ("source.json","truth.json","manifest.json"))
        name_set = {"source.json","truth.json",*[s["sid"]+".lifecycle.jsonl" for s in group["sessions"]]}
        check(set(manifest["files"])==name_set,"complete group artifact inventory")
        for name,pin in manifest["files"].items():
            check(digest(folder/name)==pin, "group evidence digest")
        for value in (source,truth,manifest):
            check((value["split"],value["group"],value["run_id"])==(part,n,registration["run_id"]),"group binding")
        for field in ("boot","clock"):
            check(source[field]==truth[field]==registration[field], "same source/GT boot and clock")
        check(last_group < source["started_ns"] == truth["started_ns"], "chronological group start")
        check(source["finished_ns"] == truth["finished_ns"] > source["started_ns"], "chronological group end")
        last_group = source["finished_ns"]
        ctr["groups"] += 1
        enrolled = {s["sid"]:s for s in group["sessions"]}
        observations = {s["sid"]:s for s in source["sessions"]}
        outcomes = {s["sid"]:s for s in truth["sessions"]}
        check(enrolled.keys()==observations.keys()==outcomes.keys(),"session inventory")
        check(len(enrolled)==len(source["sessions"])==len(truth["sessions"])==8 and not (seen&enrolled.keys()),"unique session")
        seen.update(enrolled)
        for sid,reg in enrolled.items():
            obs,gt,assignment = observations[sid],outcomes[sid],roster[sid]
            cell = (assignment["A"]["present"],assignment["B"]["present"],assignment["high"])
            check(cell not in factor_cells, "repeated assignment within group")
            factor_cells.add(cell)
            check(gt["roster_complete"] is True, "incomplete workflow roster")
            check(obs["ticks"] == [obs["origin_ns"]+delta for delta in reg["tick_offsets_ns"]], "original ticks")
            check(source["started_ns"] < obs["origin_ns"] < obs["ticks"][-1] < source["finished_ns"],"ticks within group")
            check(obs["pid"]>0 and obs["pid_start"]>0,"source session PID generation")
            samples=obs["samples"]
            previous_slot = -1
            previous_receipt = obs["origin_ns"]
            for sample in samples:
                check(sample["slot"] > previous_slot and previous_receipt<=sample["lower_ns"]<=sample["received_ns"]<=source["finished_ns"],"sample ordering")
                previous_slot,previous_receipt=sample["slot"],sample["received_ns"]
                if sample["ok"]:
                    check(all(type(sample[k]) is int and sample[k]>=0 for k in ("a","b","a_progress","b_progress")), "observed FD counts")
                    check(sample["a_progress"]<=sample["a"] and sample["b_progress"]<=sample["b"], "more progressed than open")
                    ctr["accepted_polls"] += 1
                else:
                    check(all(sample[k] is None for k in ("a","b","a_progress","b_progress")),"error sample filled")
                    ctr["error_polls"] += 1
            ctr["poll_slots_missed"] += obs["nominal_poll_slots"]-sum(s["slot"]<obs["nominal_poll_slots"] for s in samples)
            ctr["sessions"] += 1
            ctr["ticks"] += len(obs["ticks"])
            records=[json.loads(line) for line in (folder/(sid+".lifecycle.jsonl")).read_bytes().splitlines()]
            check(all(row[0]==sid and row[1] in ("A","B") for row in records),"boundary identity")
            for k in ("A","B"):
                spec=assignment[k]
                intervals=gt["truth"][k]
                check(len(intervals)==int(spec["present"]),"controller roster reconciliation")
                check(gt["operations"][k]==3*len(intervals),"completed worker operations")
                events=[row[2:] for row in records if row[1]==k]
                if not intervals:
                    check(not events,"spurious lifecycle for negative")
                else:
                    bl,bu,el,eu=intervals[0]
                    expected_events=[["BEGIN",[bl,bu]]]
                    check(obs["origin_ns"]<=bl<=bu<source["finished_ns"],"begin bounds")
                    if k=="B" and assignment["withhold_B_end"]:
                        check(el is None and eu is None,"controlled missing end")
                        ctr["missing_end"]+=1
                    else:
                        check(bu<=el<=eu<=source["finished_ns"],"end bounds")
                        expected_events.append(["END",[el,eu]])
                    check(events==expected_events, "durable lifecycle mismatch")
                check(spec["metadata_twin"]==(not spec["present"] and n%4==0),"metadata assignments")
                check(spec["postread_twin"]==(not spec["present"] and n%4==2),"post-read assignments")
                ctrl="registered" if spec["present"] else "metadata_twin" if spec["metadata_twin"] else "postread_twin" if spec["postread_twin"] else "callbacks"
                check(ctrl==gt["background_controls"][k], "preassigned controls")
                ctr[k+"_"+ctrl] += 1
                if part=="TEST":
                    duration="short" if spec["duration_ms"]==50 else "held"
                    stratum=duration if ctrl=="registered" else ctrl
                    for method in strata:
                        totals=strata[method][k].setdefault(stratum,Counter())
                        totals["sessions"]+=1
                        marked=False
                        for t in obs["ticks"]:
                            actual=0
                            if intervals:
                                lo,hi,endlo,endhi=intervals[0]
                                if endlo is not None and hi<=t<endlo:
                                    actual=1
                                elif t>=lo and (endhi is None or t<endhi):
                                    actual=None
                            tick_key=f"g{n:03d}/{sid}/{t}"
                            seen_test_ticks.add(tick_key)
                            answer=predictions[tick_key][method][k]
                            if actual==1:
                                totals["active"]+=1
                                totals["hits"]+=int(answer==1)
                            if actual is None:
                                totals["unknown_truth"]+=1
                            if answer==1:
                                marked=True
                        if ctrl!="registered":
                            totals["false_sessions"]+=int(marked)
        check(len(factor_cells)==8,"incomplete assignment factors")
    check(seen_test_ticks==predictions.keys(),"extra or missing prediction")
    check(seen==roster.keys(),"unexpected or unobserved roster entry")
    return {"predictions_sha256":expected,"capture":counts,"test_strata":strata}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("--prediction-sha")
    args=parser.parse_args()
    print(json.dumps(audit(args.root,args.prediction_sha),indent=2))
