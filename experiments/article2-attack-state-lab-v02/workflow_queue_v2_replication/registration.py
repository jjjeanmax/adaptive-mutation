"""Publish a fresh TEST registration using the frozen Q1 registration generator unchanged.

Run on the same enrolled fixture host. A temporary seed generation directory is mode
0700 and private. The public registration references the actual Q1 development groups,
while only 160 newly generated TEST assignments survive in the persistent private roster.
"""
import argparse
import os
from pathlib import Path
import shutil
import tempfile
import time

import collect_queue as source


PARENT_SHA="e97a269f7d25bb685e1053242dcc36d27cdcaac9275641592d7b2b5fd006c0c2"
PINS={"collect_queue.py":"7f9559102e43ddefcaee3d01ec1f23f9f721a714e8c0b78ab7a0e6aada95bf2d",
      "scheduler.py":"1233dc5fb78e10d89f59c2b60517000770c3b103fdeec53d41da2e98261ed74e",
      "positions.py":"95e28558a13bacc50777d7c75a40fdc0e4d6b9b029d4084c6712cc1967cab15f",
      "protocol.json":"7cfd7738b94f61b9957e4ed1342bc7751a1f1327319a1fd811035ce74aa2d891"}


def register(root,parent):
    if source.digest(parent)!=PARENT_SHA or any(source.digest(source.HERE/n)!=h for n,h in PINS.items()):
        raise ValueError("parent registration or frozen queue sampler changed")
    previous=source.load(parent)
    if not root.is_absolute() or root.exists():
        raise ValueError("new absolute TEST directory required")
    root.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=root.parent,prefix="draft-") as work:
        temp=Path(work)/"data"
        source.register(temp)
        candidate=source.load(temp/"registration.json")
        generated=source.load(temp/"roster.json")
        parent_development=[g for g in previous["groups"] if 0<=g["group"]<32]
        fresh=[g for g in candidate["groups"] if 32<=g["group"]<52]
        ids={s["sid"] for g in fresh for s in g["sessions"]}
        old_ids={s["sid"] for g in previous["groups"] for s in g["sessions"]}
        if len(ids)!=160 or ids&old_ids or candidate["seed_sha256"]==previous["seed_sha256"]:
            raise ValueError("replication is not independent")
        source.save(root/"roster.json",{sid:generated[sid] for sid in sorted(ids)})
        shutil.copytree(temp/"fixture",root/"fixture")
        (root/"seed.json").write_bytes((temp/"seed.json").read_bytes())
        candidate.update(groups=parent_development+fresh,roster_sha256=source.digest(root/"roster.json"),
            registered_ns=time.monotonic_ns(),wall_registered_ns=time.time_ns(),
            replication={"kind":"new_TEST_only","model_profile":"W-Q2",
              "description":"Unmodified Q1 sampler, scheduler and truth. Groups 0..31 refer to the real preceding Q1 development run only. Same enrolment path, new 256-bit seed, sessions, work and TEST; no re-observed development data. Runtime consumes all causal poll receipts for memory.",
              "parent_registration_sha256":PARENT_SHA,"parent_run_id":previous["run_id"],
              "registration_program_sha256":source.digest(Path(__file__)),
              "paired_reference":{"profile":"W-Q1","model_sha256":"f91c2be56bf19ff37ccf0c9622be2b0806d2d2ea0af4ac451b10f2e5758315e5",
                  "policy_sha256":"dff5a4921aab316b4b1a5b4885dad6d5f4d70f549d2b2d1f3bbc2bcd08e7f9b4",
                  "runtime_sha256":"352003f9d95ec8892dfd84f369a93ed4c42a1928dcf5cd724d5e7dc605d58214",
                  "comparison":"Frozen Q1 on same Q2 causal receipts and repeated cohort. Paired per code, known tick and whole absent session. Hold out TEST outcomes until hashes of both Q2 and Q1 predictions are recorded."},
              "borrowed_parent_group_ids":list(range(32)),"fresh_test_group_ids":list(range(32,52))})
        source.save(root/"registration.json",candidate)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("parent_registration",type=Path)
    args=parser.parse_args()
    os.umask(0o077)
    register(args.root,args.parent_registration)
