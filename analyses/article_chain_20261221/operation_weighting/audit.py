"""Offline comparisons on synthetic inputs only. No incident or latency ground truth."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2] / "experiments" / "article2-attack-state-lab-v02"
BASE = "a119080494484606ad1b06a5bd4cdb96297f3fce"
METHOD = "5e02b20dd8c2ba611be4a4a43709087b13a7d76b"


def source(revision, code):
    # Export only observer and queue modules from each named commit.
    with tempfile.TemporaryDirectory() as work:
        files = subprocess.check_output([
            "git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-C", str(LAB),
            "archive", "--format=zip", revision, "--",
            ":(glob)workflow_phase_review/*.py", ":(glob)workflow_queue*/*.py"
        ])
        with ZipFile(io.BytesIO(files)) as archive:
            archive.extractall(work)
        return json.loads(subprocess.check_output(
            [sys.executable, "-B", "-S", "-X", "utf8", "-c", code], cwd=work))


SERVICE = """
from collections import Counter, defaultdict
from workflow_phase_review import test_lineage_receipt as T
import json
v = T.fixture
out = defaultdict(Counter)

def assess(case, p, a, b):
    observer = v.TaskPhaseObserver(v.KEY, v.SOURCES, measured_work=True)
    v.feed(observer, a, 9)
    observer.decide(10)
    v.feed(observer, b, 12)
    row = observer.decide(13)
    answer = row['phases']
    cell = out[case]
    cell['rows'] += 1
    cell['correct_singleton'] += int(answer == [p])
    cell['wrong_singleton'] += int(len(answer) == 1 and p not in answer)
    cell['several'] += int(len(answer) > 1)
    cell['excluded'] += int(p not in answer)

for p in v.PHASES:
    assess("intact", p, *T.cuts(p))
    for role in ("src", "dst", "other"):
        a,b = T.cuts(p)
        call = v.find(a,'client')['items'][0]
        ep = ("inside" if p=="q1" else "rim") if role=="other" else call[role]
        next(z for z in v.find(a,'map')['items'] if z['endpoint']==ep)['zone'] = "earlier"
        assess("moved_"+role, p, a, b)
    for channels in (("dispatch",), ("process",), ("dispatch","process")):
        a,b = T.cuts(p)
        for batch in (a,b):
            for channel in channels:
                value = v.find(batch,channel)['items'][0]
                value['root'] = value['root'].replace("invocation", "control")
        assess("unreliable_"+"_".join(channels), p, a, b)
    a,b = T.cuts(p)
    for batch in (a,b):
        for ledger in ("orders","anchors"):
            v.find(batch,ledger)['items'].clear()
    assess("no_attribution", p, a, b)

for p,other in (('q1','q2'),('q2','q4'),('q4','q1')):
    for channels in (('client',), ('service',), ('client','service')):
        a,b = T.cuts(p)
        for channel in channels:
            entry = v.find(v.sample(other),channel)['items'][0]
            entry['id'] = 'another-call'
            v.find(a,channel)['items'].append(entry)
        assess("inconsistent_"+"_".join(channels), p, a, b)
print(json.dumps(out))
"""

REPEATS = """
from workflow_phase_review import test_operation_gate as T, external_gate as g
import json
out = {}
for k in range(1, 38):
    example = T.OperationGateTests()
    try:
        pair = [example.trial(p, repeat=k, wrong=True).score()
                for p in (g.INCIDENT_PROFILE,g.OPERATION_PROFILE)]
        old,new = pair
        if old['per_phase'] != new['per_phase']:
            raise ValueError("Tick measurements changed")
        cell = new['operation_validation']['ordinary_same_use']['q5']
        tick = new['matched_risk']['matched_q0']['same_secondary_use']['ordinary_by_phase']['q5']
        if (cell['units'] != 2 or cell['current_correct_count_bounds'] != [1,1]
                or cell['truth_exclusion_count_bounds'] != [1,1]
                or tick['known_phase_ticks'] != k+1 or tick['current_correct_count_bounds'] != [k,k]
                or tick['truth_exclusion_count_bounds'] != [1,1]):
            raise ValueError(k)
        label = " / ".join(r['status'] for r in pair)
        out.setdefault(label,[]).append(k)
    finally:
        example.doCleanups()
print(json.dumps(out))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    outputs = {"service": {r: source(r, SERVICE) for r in (BASE, METHOD)},
               "repeat_counts_by_profile9_then_10": source(METHOD, REPEATS)}
    if args.verify:
        if outputs != json.loads((HERE / "result.json").read_text(encoding="utf-8")):
            raise SystemExit("Synthetic comparison mismatch")
        print("Both revisions and 37 paired repeat counts verified")
    else:
        print(json.dumps(outputs, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
