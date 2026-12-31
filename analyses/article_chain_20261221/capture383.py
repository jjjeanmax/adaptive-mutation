"""Observed prefixes only. No raw client data are persisted."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from anonymous365 import ref, ROOT, safe
from capture382 import model, a, require, verify_or_write
from calibration369 import digest, Stream
from phase_request_predecessor import Observer, Cursor, Decision

PINS = dict(ref.ARCHIVES,
    r04=('article2_r04_20261031T181813Z.tar.gz',
         '971aefe14217a805054d9da91f5bd58f9e1b6677a89292cd5a7c2098ec41fe45',72))
MS = 1_000_000


def runs():
    for path, pin in a.PINS.items():
        name = Path(path).stem
        if name not in ('r04','r05'):
            continue
        data = safe(a.BASE/path).read_bytes()
        require(sha256(data).hexdigest()==pin)
        chosen = {r['id']:r for r in json.loads(zlib.decompress(data)) if r['split']=='test'}
        require(len(chosen)=={'r04':24,'r05':36}[name])
        file, primary, n = PINS[name]
        seen = set()
        with safe(ROOT/file).open('rb') as f:
            require(file_digest(f,'sha256').hexdigest()==primary)
            f.seek(0)
            with tarfile.open(fileobj=f, mode='r|gz') as arc:
                for m in arc:
                    if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                        continue
                    key = Path(m.name).stem
                    require(key not in seen)
                    seen.add(key)
                    if key in chosen:
                        row = json.load(arc.extractfile(m))
                        require(row['run_id']==key and row['split']=='test')
                        yield name, row, chosen[key]
        require(len(seen)==n and set(chosen)<=seen)


def replay(row, params):
    # Always allow two possible clients. No hint about the scenario.
    state = Observer(*params)
    series = [(e['received_s'],i,e) for i,e in ref.direct(row).items()]
    series.extend((c['time_s'],None,c) for c in row['clients'])
    series.sort(key=lambda t:t[0])
    out = {}
    for stamp,i,e in series:
        if stamp >= row['observation_end_s']:
            break
        t = round(stamp*1_000_000_000)
        if i is None:
            state.return_at(t,ref.ACTORS.index(e['actor']),e['status'])
        else:
            op = a.operation((e['target'], e['method'], None,e['path']))
            out[i] = state.issue_at(t,e['method'],op)
            state.observe(e['status'])
    return out


def evaluate(rows, params):
    results = defaultdict(lambda:defaultdict(Counter))
    bins = Counter()
    fingerprints = []
    for name,row,rec,out in rows:
        bins[name+'_records'] += 1
        events = ref.direct(row)
        links = ref.compatibility(events,row['clients'])
        times = [e['time_s'] for e in row['truth']]
        previous = [None, None]
        matched = []
        legacy = [Stream(*params), Stream(*params)]
        ordinal = [0,0]
        fingerprints.append(digest(out))
        for i, choices in out.items():
            role, _ = links[i]
            event = events[i]
            bins[name+'_direct'] += 1
            if role not in ref.ACTORS:
                bins[name+'_ambiguous'] += 1
                continue
            lane = ref.ACTORS.index(role)
            t = event['received_s']
            q = row['truth'][bisect_right(times,t)-1]['state'] if lane else 0
            truth = 1<<q
            record = [event['target'],event['method'],None,event['path'],event['status'],role,q,t]
            matched.append(record)
            op = a.operation(record)
            old = legacy[lane].issue(ordinal[lane],*a.request(op))
            legacy[lane].finish(event['status'])
            ordinal[lane] += 1
            base, repeat, new = choices
            require(base.masks[lane] and repeat.masks[lane] and new.masks[lane])
            p = new.cursors[lane]
            other = new.cursors[1-lane]
            wrong = new.choose(other,complete=True,error_ns=MS)
            tests = {
                'compact_known': Decision(old,lane),
                'raw_known': Decision(base.masks[lane],lane),
                'repeat_known': Decision(repeat.masks[lane],lane),
                'new_known': Decision(new.masks[lane],lane),
                'absent': new.choose(None,complete=True),
                'number': new.choose(Cursor(p.count,None),complete=True),
                'clock': new.envelope(lane,MS),
                'swapped': wrong,
            }
            tags = ['all','all_q'+str(q),role,name]
            prior = previous[lane]
            if prior is not None:
                pq,pop,pc = prior
                require(p.count > pc)
                hidden = p.count-pc-1
                if op==pop=='G':
                    bins['GG_q'+str(q)+'_gap'+str(min(hidden,1))] += 1
                if pq!=q:
                    tags += ['transition','to_q'+str(q),name+'_transition']
                    if old!=truth:
                        bins['miss_q'+str(q)+'_gap'+str(min(hidden,1))] += 1
                        if op==pop=='G':
                            bins['GG_miss_q'+str(q)+'_gap'+str(min(hidden,1))] += 1
                    if q==1 and ordinal[lane]==2:
                        tags += ['second_q1']
                        bins['second_q1_equal_count'] += int(p.count==other.count)
                if hidden:
                    tags += ['after_hidden']
            previous[lane] = q, op, p.count
            for key, (mask,k) in tests.items():
                correct = mask==truth
                linked = k==lane
                if key!='swapped':
                    require(k is None or linked)
                packed = dict(n=1, correct=correct, joint=correct and linked,
                              excluded=not mask&truth, wrong_lane=k is not None and not linked,
                              assigned=linked, gained=correct and old!=truth,
                              lost=not correct and old==truth,
                              new_exclusion=bool(old&truth and not mask&truth))
                for tag in tags:
                    results[tag][key].update(packed)
        require(len(out)-len(matched)==rec['miss'])
        require(matched==[x[:2]+[None]+x[3:] for x in rec['rows']])
    require(len(fingerprints)==60)
    require(results['all']['compact_known']['correct']==33525)
    require(results['transition']['compact_known']['correct']==399)
    return dict(conditional=digest(fingerprints), audit=dict(bins),
                groups={group:dict(arms) for group,arms in results.items()})


def run():
    require(sys.argv[1:] in (['--seal'],['--score']))
    params = model()
    sealed = []
    def measured():
        for name,row,rec in runs():
            out = replay(row, params)
            sealed.append(digest(out))
            yield name,row,rec,out
    if sys.argv[1:] == ['--seal']:
        for _ in measured():
            pass
        require(len(sealed)==60)
        verify_or_write('seal383.json',dict(conditional=digest(sealed),blocks=sealed))
    else:
        pin = json.loads((HERE/'seal383.json').read_bytes())
        def checked():
            for n, item in enumerate(measured()):
                require(sealed[n]==pin['blocks'][n])
                yield item
        result = evaluate(checked(),params)
        require(pin == dict(conditional=result['conditional'],blocks=sealed))
        verify_or_write('results383.json',result)
        print(result['audit'])


if __name__ == '__main__':
    run()
