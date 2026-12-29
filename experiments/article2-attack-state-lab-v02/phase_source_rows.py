"""Source-side controls on synthetic immutable snapshots. No external actions."""
from struct import Struct
from phase_row_dependency import Job, Need, estimate, _positions, _valid

SOURCE = Struct("<32I")
TRIPLE = Struct("<III")


def release(job, assigned, pending, arm, clock):
    if (not _valid(job) or not _positions(assigned)
            or type(arm) is not int or arm not in range(5)):
        raise ValueError("unbound source release")
    if arm in (0,3):
        return 0,0,0,0,0,int(arm==3)
    report = estimate(job,assigned,pending)
    issued = clock()
    return register(report,job,arm,issued,clock)


def register(report,job,arm,issued,clock):
    received = clock()
    if not _valid(job) or not _valid(report.owner) or report.owner!=job:
        raise ValueError("mismatched estimate")
    # Arms 1 and 2 have identical information and differ in the decision path.
    if arm==1:
        limited = bool(report.added)
    elif arm==2:
        limited = report.forced in (8,32)
    elif arm==4:
        limited = report.added is None or bool(report.added)
    else:
        raise ValueError("wrong rule")
    value = (report.forced,report.cautious,int(limited))
    registered = clock()
    if not 0<issued<=received<=registered:
        raise ValueError("clock")
    return issued,received,registered,*value


def packet(doc,assigned,limited):
    if (type(doc) is not bytes or len(doc)!=SOURCE.size or not _positions(assigned)
            or type(limited) is not int or limited not in (0,1)):
        raise ValueError("invalid scope or document")
    cells = SOURCE.unpack(doc)
    positions = sorted(assigned) if limited else range(16)
    return b"".join(TRIPLE.pack(j,cells[2*j],cells[2*j+1]) for j in positions)


def unpack(blob):
    if (type(blob) is not bytes or not 0<len(blob)<=TRIPLE.size*16
            or len(blob)%TRIPLE.size):
        raise ValueError("message size")
    triplets = tuple(TRIPLE.iter_unpack(blob))
    rows = tuple(t[0] for t in triplets)
    if not _positions(rows) or tuple(sorted(rows))!=rows:
        raise ValueError("invalid transmitted positions")
    return triplets
