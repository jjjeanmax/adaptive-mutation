"""Retrospective predicate support only. No estimator, decision or security policy."""
from collections import Counter, deque
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import transfer262 as prior
from fit299 import subtype
from phase_request_sequence_support import symbol
import phase_request_denial_classes as new

a, check = prior.a, prior.check
DEST = HERE/'weaker311.json'
TESTS = ('routine','survey')


class Line:
    """No client identity, current response or reference in test()."""
    def __init__(self):
        self.chain = deque(maxlen=new.DEPTH)
        self.snap = None
        self.last = None

    def test(self, at, site, op):
        if self.last:
            t, previous_site = self.last
            if not 0 < at-t <= new.GAP:
                self.chain.clear()
                self.snap = None
            if previous_site != site:
                self.snap = None
        outputs = dict(zip(new.ARMS,new.compare(25,self.snap,op),strict=True))
        check(not (outputs["routine"] == 1 and outputs["survey"] == 8))
        return outputs["routine"] == 1, outputs["survey"] == 8

    def returned(self, at, site, op, status):
        # This is the previous observed client status, not proof of key rotation.
        if op == 'O' and status == 200:
            flags = 0
            for service, value in self.chain:
                if service == site:
                    flags |= value
            self.snap = new.Snapshot(flags)
            self.chain.clear()
        elif self.snap and op in ('C','H','J','R') and status == 200:
            self.snap = new.Snapshot(self.snap.flags, self.snap.only_reads and op=='C',
                                     self.snap.read or op=='C')
        else:
            self.snap = None
        self.chain.append((site,new.evidence(op,status)))
        self.last = at,site


def inspect(r, counts):
    prior.support(r,counts)
    # This lookup may require future replies. Supply only the anonymous line to
    # the test. For a separate control, also record when that lookup resolved.
    links = a.REF.compatibility(a.REF.direct(r),r["clients"])
    change = prior.routing.change(r)
    reset, seen_sites = False, {}
    lines, pending, hits, reads = [Line(), Line()], {}, [], []
    for at,i,item,status in a.timeline(r):
        if i is None:
            if item in pending:
                stamp,site,op = pending.pop(item)
                check(stamp<at)
                lines[item].returned(stamp,site,op,status)
            continue
        method,site = item
        e = r["events"][i]
        check(seen_sites.setdefault(e["target"],len(seen_sites))==site)
        if not reset and prior.routing.visible(change,seen_sites,at):
            reset = True
            lines, pending = [Line(), Line()], {}
        actor,known = links[i]
        counts['requests'] += 1
        if actor not in a.REF.ACTORS:
            counts['unresolved'] += 1
            lines, pending = [Line(), Line()], {}
            continue
        lane = a.REF.ACTORS.index(actor)
        check(lane not in pending and known is not None)
        op = symbol(prior.handler(method,e["path"]),subtype(e["path"]))
        if op == 'C':
            reads.append((i,lane))
        # Test first. Only the later return on this lane supplies a status.
        hit = lines[lane].test(at,site,op)
        pending[lane] = at,site,op
        if any(hit):
            hits.append((i,lane,op,TESTS[hit.index(True)],known<=e["received_s"],
                         lines[lane].snap.flags))
    # The reference joins only after completing this replay.
    gold, used = a.ARCH.p.targets(r), set()
    for i,lane in reads:
        counts["all_assigned_C"] += 1
        counts["all_assigned_C/q3"] += int(bool(lane) and gold[i][1] == 3)
    for i,lane,op,test,known_now,flags in hits:
        check(gold[i][0]==lane)
        phase = gold[i][1] if lane else 0
        counts[test] += 1
        counts[f"{test}/q{phase}"] += 1
        counts[f"{test}/{op}"] += 1
        if test == "routine" and phase != 0:
            counts[f"{test}/nonzero/flags_{flags}"] += 1
        counts[f"{test}/current_line_resolved"] += known_now
        used.add(test)
    for test in used:
        counts[test+'/runs'] += 1


def pins():
    paths = (Path(__file__),HERE/'PLAN311.md', HERE/'fit299.py',
             a.LAB/'phase_request_sequence_support.py',Path(new.__file__))
    return prior.version() | {f.name:a.c.digest(f) for f in paths}


def report(folder):
    version = pins()
    results = {}
    for part in a.PARTS:
        rows = a.source(folder,part)
        counts = Counter(runs=len(rows),unresolved=0,dual_key=0)
        for r in rows:
            inspect(r,counts)
        check(counts['requests']==a.N[part])
        for test in TESTS:
            check(sum(counts[f"{test}/q{q}"] for q in range(6))==counts[test])
            check(sum(counts[f"{test}/{op}"] for op in 'CHJR')==counts[test])
        results[part] = counts
        print(part, dict(counts))
    check(version==pins())
    return dict(results=results,pins=version,mask=25,history=new.DEPTH,gap_ns=new.GAP,
                sources={'r04':a.R04, **{k:v[1] for k,v in a.REF.ARCHIVES.items()}},
                assignment='retrospective', verified_rotation=False, verified_join=False,
                model_evaluated=False, delivery=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(a.verify_or_write(DEST,report(Path(sys.argv[1])),len(sys.argv)==3))
