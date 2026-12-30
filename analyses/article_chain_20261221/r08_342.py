"""Passive R08B, with capture and label joins in separate commands."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture342 as fit
import capture322 as cap
import phase_request_independent as split
import phase_request_ingress as ingress
from phase_request_arrival import Call
from phase_request_pooled import ALL

BASE = Path('G:/dissertation/Lab02')
# Use the archive entry beside the pinned inventory. The entry resolves to G.
ROOT = HERE.parents[2]/'.local-eve-recovery/loopback-entity-prepared-20261105-review-03'
RAW = BASE / 'series342/r08_342.z'
PRIOR = BASE / 'series335/forecasts335.json'
OUT = HERE / 'r08_342.json'
NAMES = ('pool','strict','reset','hidden')
KEYS = (*NAMES,'329N')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation, digest or order')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pins():
    check(ROOT.resolve(strict=True).drive.upper()=='G:' and RAW.resolve().drive.upper()=='G:')
    known = json.loads((HERE/'seal342.json').read_bytes())['sha256']
    check(digest(fit.DEST)==known)
    plan = json.loads(zlib.decompress(fit.DEST.read_bytes()))
    check(plan['pins']==fit.pins())
    paths = (Path(__file__),Path(split.__file__),Path(ingress.__file__),
             Path(cap.__file__),Path(cap.p.__file__),Path(cap.a.ARCH.m.__file__),
             HERE/'seal335.json',HERE/'score294.py')
    return {f.name:digest(f) for f in paths} | {'fit':known,'keys':plan['keys'][1],
            'pooled_module':plan['pins']['pooled'],'inventory':cap.a.ARCH.m.PUBLIC_SHA}


class Lane:
    disabled = False

    def __init__(self, model):
        self.model = model
        self.pool = model.stream()
        self.reset = model.stream()
        self.hidden = model.stream()
        self.prev = -1

    def issue(self, event, *, subtype):
        at, q = event[:2]
        self.call = q
        self.tie = self.prev == at
        self.prev = at
        self.current = (self.pool.issue(subtype), self.reset.issue(subtype),
                        self.hidden.issue(subtype))
        first, _, hidden = self.current
        check(first & hidden == first)
        return first

    def finish(self, token, *, authorizations=None, ordinary=None):
        q = self.call
        check(token==q.token and (ordinary is None)!=(authorizations is None))
        if authorizations is not None:
            match = ingress.reconcile(q,authorizations)
            if match is None:
                # Split disables this line. Never substitute a later HTTP result.
                return False
            rotated = match[1]
            status = 200 if rotated else 401  # model distinguishes only success vs other
        else:
            check(ordinary[0].token==token and ordinary[0].after==q.before)
            rotated = False
            status = ordinary[0].status
        self.pool.finish(status)
        self.reset.finish(status)
        self.hidden.finish(None)
        if rotated:
            self.reset = self.model.stream()
        return True


def capture_one(rec, model):
    # This generator yields request metadata before it reads that request's
    # closing record. Separate iterator below reads only the visible route.
    frames = cap.source(rec)
    reader = split.Split(lambda: Lane(model))
    addresses, lanes = {}, {}
    rows = bytearray()
    prev = -1
    for ev in rec['events']:
        if not cap.p.direct(ev):
            continue
        at, token, before, method, site, kind = next(frames)
        check(token==ev['request_id'] and before==ev['server_session_before_id']
              and prev<=at and ev['session_binding_status']=='actual_server_request_session')
        # Decode a public service route, never an actor or a file name.
        op = {1:'G' if ev['path']=='/' else 'D', 2:'C', 3:'O',
              4:'H' if ev['path']=='/handoff' else 'J', 5:'R', 6:'X'}[kind]
        call = Call(token,before,method,addresses.setdefault(site,len(addresses)),kind)
        if at != prev:
            active = set(reader.active)
            seen = set()
            opening = False
        # Reject any same-timestamp dependency on an earlier response. A fresh
        # alias following a same-tick open is not known to be an independent line.
        blocked = before in seen or (opening and before not in active)
        seen.add(before)
        opening |= op=='O'
        first = reader.issue((at,call,(),None,None,()),subtype=op)
        if reader.pending and reader.pending[0] not in reader.failed:
            lane = reader.pending[0]
            idx = lanes.setdefault(lane,1+len(lanes))
            pool,reset,hidden = lane.current
            check(pool==first and (not lane.tie or blocked))
            tie = lane.tie
        else:
            check(first==ALL)
            pool=reset=hidden=ALL
            idx=tie=0
        rows.extend((pool,ALL if blocked else pool,reset,hidden,
                     idx,int(tie),int(blocked),int(prev==at)))
        # No current closure, status, note, future operation or actor above.
        completion = next(frames)
        grants = reply = None
        if op=='O':
            grants = tuple(ingress.Grant(t,b,addresses.get(s,-1),u,ok)
                           for t,b,s,u,ok in completion)
        else:
            reply = completion
        ok = reader.finish(token,authorizations=grants,ordinary=reply)
        check(ok or reader.failed or reader.stop_all)
        prev = at
    check(next(frames,None) is None and 1<=len(lanes)<=2)
    return rows.hex()


def capture():
    check(not RAW.exists())
    stamp = pins()
    train = list(fit.training())
    check(len(train)==672)
    model = fit.p.fit(train)
    check(len(model.table)==stamp['keys'])
    records = [capture_one(rec,model) for rec in cap.a.ARCH.m.source(ROOT)]
    check(len(records)==12 and sum(map(len,records))==6088*16 and stamp==pins())
    with RAW.open('xb') as f:
        f.write(zlib.compress(json.dumps(dict(pins=stamp,records=records),
                              sort_keys=True,separators=(',',':')).encode('ascii'),9))
    print(digest(RAW))


def inc(c, mask, q, base):
    bit = 1<<q
    c.update(n=1,exact=int(mask==bit),excluded=int(not mask&bit),
             lost=int(base==bit and mask!=bit),gained=int(base!=bit and mask==bit),
             new_exclusions=int(bool(base&bit) and not mask&bit),
             resolved=int(not base&bit and bool(mask&bit)))


def score(pin):
    check(digest(RAW)==pin)
    sealed = json.loads(zlib.decompress(RAW.read_bytes()))
    check(sealed['pins']==pins())
    # All joins to labels, old answers and actor metadata occur after the seal.
    from score294 import metadata
    check(digest(PRIOR)==json.loads((HERE/'seal335.json').read_bytes())['forecasts'])
    old = json.loads(PRIOR.read_bytes())['r08b']
    tables, gates, pairs = (defaultdict(Counter) for _ in range(3))
    checks = Counter()
    for i, (hexdata,(refs,edges,_,views)) in enumerate(zip(
            sealed['records'],metadata(ROOT),strict=True)):
        base = cap.unpack(old[str(i)]['physical/none'])
        data = bytes.fromhex(hexdata)
        check(len(data)==8*len(base) and len(base)==len(refs))
        owners = defaultdict(set)
        used = defaultdict(set)
        rows = []
        for j, r in enumerate(refs):
            actor=r[2]
            pool,strict,reset,hidden,lane,tied,blocked,stamp = data[8*j:8*j+8]
            check(actor in ('legit','agent') and lane in (0,1,2))
            if lane:
                owners[lane].add(actor)
                used[actor].add(lane)
            checks.update(total=1,unbound=int(lane==0),same_lane=tied,
                          repeated_stamp=stamp,strict_blocked=blocked,
                          blocked_bound=int(lane!=0 and blocked))
            row = (pool,strict,reset,hidden,base[j])
            check(1<=min(row)<=max(row)<=63)
            rows.append(row)
        checks.update(records=1,lanes=len(owners),mixed=sum(len(v)>1 for v in owners.values()),
                      fragmented=sum(len(v)>1 for v in used.values()))
        for view in ('primary','ordered'):
            labels = views[view]
            check(len(labels)==len(rows))
            for h,who in enumerate(KEYS):
                group = view+'/'+who
                phase = defaultdict(Counter)
                for j,q in enumerate(labels):
                    mask = rows[j][h]
                    inc(phase[q],mask,q,base[j])
                    inc(tables[group+'/all'],mask,q,base[j])
                    if q==0:
                        inc(tables[group+'/'+refs[j][2]+'_q0'],mask,q,base[j])
                for q,v in phase.items():
                    tables[group+f'/q{q}'].update(v)
                passes = all(5*v['exact']>=4*v['n'] and 20*v['excluded']<=v['n']
                             for v in phase.values())
                gates[group].update(records=1,present=int(passes),full=int(len(phase)==6),
                                    passed=int(len(phase)==6 and passes))
                for q,x,y,_ in edges:
                    if q==3:
                        check(views['ordered'][x]==0 and views['ordered'][y]==3)
                        left,right = rows[x][h],rows[y][h]
                        pairs[group].update(n=1,both=int(left==1 and right==8),
                            exact_q0=int(left==1),exact_q3=int(right==8),same=int(left==right),
                            ex_q0=int(not left&1),ex_q3=int(not right&8),
                            reference_agrees=int(labels[x]==0 and labels[y]==3))
    check(checks['total']==6088 and digest(RAW)==pin)
    return dict(sha256=pin, prior=digest(PRIOR), pins=sealed['pins'],
                binding=checks,by_phase=tables,records=gates,pair_ordered_target=pairs)


if __name__=='__main__':
    if sys.argv[1:]==['--capture']:
        capture()
    else:
        check(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']))
        result = score(sys.argv[1])
        text = json.dumps(result,sort_keys=True,indent=2)+'\n'
        if sys.argv[2:]:
            with OUT.open('x',encoding='utf-8',newline='\n') as f:
                f.write(text)
        check(text==OUT.read_text('utf-8'))
        print(sha256(text.encode()).hexdigest())
