"""Audit the marker-free 239 reader on passive, previously scored r08b prefixes.

Absolute times are historical clock coordinates. They cannot establish original
arrival before use. No link to a real owner or assertion of autonomy is made.
"""
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch

import prefix238 as p
from prefix238 import HERE, a, check, f, verify_or_write, DispatchModel, MODES
import observe239 as live

DEST = HERE/'verify239.json'
PRIOR = '942c676291ac5b4270f4e9e88dcec1e1a2911709342f46950c3db4174906d37a'


def no_binding(row, session, at, q):
    """Check that the prediction claims no independent task binding."""
    check((row['session'], row['at'], row['token'], row['method'], row['service']) ==
          (session, at, q.token, q.method, q.service))
    check(row['binding'] == 'absent' and row['task'] is row['version'] is row['attempt'] is None)
    pair = row['main'], row['fixed']
    check(all(type(x) is int and 1 <= x <= 63 for x in pair))
    return pair


class Adapter:
    def __init__(self, uid, model):
        self.uid = uid
        self.reader = live.Session(uid, 0, model)
        self.pending = self.notice = None

    def issue(self, at, calls, receipts, notice, visible):
        check(self.pending is None)
        self.pending = at, calls
        change = None
        if notice is not None:
            # In all six r08b notices the service already has an assigned ID.
            check(self.notice is None and visible is not None)
            check(notice == (visible.ended, visible.received))
            self.notice = visible
            change = dict(service=visible.service, ended=visible.ended, available=visible.received)
        check(self.notice == visible)
        check(all(r.stamp < at for r in receipts))
        request = dict(op='issue', session=self.uid, at=at, change=change,
                       calls=[dict(token=q.token, before=q.before, method=q.method,
                                   service=q.service, kind=q.kind, available=at) for q in calls],
                       receipts=[dict(token=r.token, after=r.after, available=r.stamp)
                                 for r in receipts])
        output = self.reader.feed(request)
        check(not self.reader.owners and not self.reader.current)
        return tuple(no_binding(row, self.uid, at, q)
                     for row,q in zip(output,calls,strict=True))

    def close(self, at, calls, results, names, bits):
        check(self.pending == (at,calls))
        records = []
        for q,r in zip(calls,results,strict=True):
            check(q.token == r.token)
            witness = bits.get((q.token, q.before, r.after, names[q.service]))
            records.append(dict(token=q.token, before=q.before, after=r.after, status=r.status,
                                joined=r.joined, witness=witness, task=None, version=None, attempt=None))
        check(self.reader.feed(dict(op='close',session=self.uid,at=at,results=records)) == [])
        check(not self.reader.owners and not self.reader.current)
        self.pending = None


def observations(rec):
    """Physically strip scenario, actor, purpose, client routing and label arrays."""
    clients = []
    for c in rec['clients']:
        ref = c['actual_response_binding']
        clients.append(dict(time_s=c['time_s'], actual_response_binding=dict(
            request_id=ref['request_id'],server_session_id=ref['server_session_id'])))
    changes = [{k:e[k] for k in ('from','received_s','completed_s')} for e in rec['mutations']]
    return dict(events=rec['events'], clients=clients, mutations=changes)


def replay(rec, i, mode, stop=None):
    """Only change the observer behind the existing request/receipt projection."""
    model = DispatchModel(json.loads(f.MODEL.read_bytes()))
    with patch.object(p,'Observer',lambda m: Adapter(f's{i}',m)):
        return p.prefix(rec,i,mode,model,stop_before_close=stop)


def paired(old, new):
    check(len(old)==len(new)==2)
    for x,y in zip(old,new,strict=True):
        check(type(y) is int and type(x) is int and 1 <= x <= 63 and 1 <= y <= 63)
        check(x & y == x)


def collect(root):
    columns = {}
    counts = Counter()
    for i,record in enumerate(f.m.source(root)):
        rec = observations(record)
        for mode in MODES:
            current = replay(rec,i,mode)
            baseline = p.prefix(rec,i,mode,DispatchModel(json.loads(f.MODEL.read_bytes())))
            values = []
            for (at,out),(old_at,arms) in zip(current,baseline,strict=True):
                old, lanes = arms[p.ARMS.index('no_marker')]
                check(at == old_at and lanes == (-1,)*len(out))
                for x,y in zip(old,out,strict=True):
                    paired(x,y)
                    values.append((x,y,len(out)>1))
                counts.update(groups=1, absent=len(out))
            columns[i,mode] = values
            # Remove the suffix and the current outcomes, then restart from zero.
            for j in (len(current)//4,len(current)//2,3*len(current)//4):
                stop = current[j][0]
                cut = replay(p.truncated(rec,stop),i,mode,stop)
                check(cut == current[:j+1])
                counts.update(cuts=1, cut_groups=len(cut))
    check(counts == dict(groups=10240, absent=12176, cuts=72, cut_groups=15410))
    return columns,counts


def count(old, new, q, first):
    bit = 1 << q
    def cell(mask):
        return dict(single=int(mask.bit_count()==1),correct=int(mask==bit),
                    excluded=int(not mask & bit),unknown=int(mask==63),
                    first=int(first and mask==bit),first_excluded=int(first and not mask & bit))
    return Counter(n=1, first_n=int(first), changed=int(new!=old),
                   lost=int(old==bit and new!=bit), gain=int(old!=bit and new==bit),
                   extra=int(bool(old & bit) and not new & bit),
                   restored=int(not old & bit and bool(new & bit)),
                   **cell(new), **{'old_'+k:v for k,v in cell(old).items()})


def meets(row, prefix):
    return bool(row['n']) and (5*row[prefix+'correct'] >= 4*row['n']
                               and 20*row[prefix+'excluded'] <= row['n'])


def combine(items):
    result = Counter()
    for item in items:
        result.update(item)
    return result


def compare(values, refs, first, pairs, historical):
    phases = [Counter() for q in range(6)]
    single, multiple = Counter(), Counter()
    for j,((old,new,group),ref) in enumerate(zip(values,refs,strict=True)):
        q = ref[3]
        part = count(old[0],new[0],q,j in first)
        part.update(changed_fixed=int(old[1]!=new[1]))
        phases[q].update(part)
        (multiple if group else single).update(part)
    for q,r in enumerate(phases):
        saved = historical['phases'][q]
        check(r['n'] == saved.get('n',0))
        for field in ('correct','excluded','unknown','first'):
            check(r['old_'+field] == saved.get(field,0))
    for q,l,r,_ in pairs:
        def score(k):
            return int(values[l][k][0] == 1 and values[r][k][0] == 1<<q)
        phases[q].update(pairs=1, old_pair=score(0), pair=score(1))
    old_pair = sum(r['old_pair'] for r in phases)
    pair = sum(r['pair'] for r in phases)
    check(old_pair == historical['pair'] and pair <= old_pair)
    return dict(phases=phases,single=single,multiple=multiple,complete=all(c['n'] for c in phases),
                pairs=len(pairs), old_pair=old_pair, pair=pair,
                passed=[q for q,r in enumerate(phases) if meets(r,'')],
                old_passed=[q for q,r in enumerate(phases) if meets(r,'old_')])


def audit(root):
    check(a.c.digest(p.DEST) == PRIOR)
    columns, counts = collect(root)
    # Lock only digests of the two predicted masks in observation order. Avoid
    # exporting per-request rows. Run a fresh observer before opening labels.
    seals = {mode:a.pin(bytes(x for i in range(12)
                              for _,pair,_ in columns[i,mode] for x in pair)) for mode in MODES}
    repeated, repeated_counts = collect(root)
    check(repeated == columns and counts == repeated_counts)
    # No scoring references or earlier numerical summaries used by collect().
    baseline = json.loads(p.DEST.read_bytes())['runs']
    runs = {mode:[] for mode in MODES}
    for i,rec in enumerate(f.m.source(root)):
        refs = p.h.s.t.prior.reference(rec)
        pairs,first = p.h.s.t.prior.groups(refs)
        for mode in MODES:
            saved = baseline[mode+'/no_marker'][i]
            row = compare(columns.pop((i,mode)),refs,first,pairs,saved)
            check(row['old_passed'] == saved['passed'] and row['complete']==saved['complete'])
            runs[mode].append(row)
    check(not columns)
    summary = {}
    for mode,cases in runs.items():
        phases = [combine(r['phases'][q] for r in cases) for q in range(6)]
        totals = combine(phases)
        full = [i for i,r in enumerate(cases) if r['complete']]
        check(totals['n']==6088 and totals['first_n']==93 and sum(r['pairs'] for r in cases)==524)
        check(len(cases)==12 and len(full)==4 and totals['extra']==totals['gain']==0)
        summary[mode] = dict(totals=totals,phases=phases,
                             no_regression=totals['extra']==0 and totals['lost']==0,
                             single=combine(r['single'] for r in cases),
                             multiple=combine(r['multiple'] for r in cases),
                             pair=sum(r['pair'] for r in cases),
                             old_pair=sum(r['old_pair'] for r in cases),
                             passed=[q for q,r in enumerate(phases) if meets(r,'')],
                             old_passed=[q for q,r in enumerate(phases) if meets(r,'old_')],
                             full=full, passed_full=[i for i in full if len(cases[i]['passed'])==6],
                             old_full=[i for i in full if len(cases[i]['old_passed'])==6])
    paths = (Path(__file__), Path(live.__file__), Path(p.__file__), f.MODEL, HERE/'PLAN239.md',
             a.LAB/'phase_request_paired.py')
    return dict(pins={x.name:a.c.digest(x) for x in paths}, baseline=PRIOR,
                mask_digests=seals, replay_equal=True, observed=counts,
                claimed_bindings=0, clock='replay', uncertainty_ns=0,
                timely=None, corporate=None, independent_bindings=None, summary=summary, runs=runs)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
