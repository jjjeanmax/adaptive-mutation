"""Retrospective whole-archive impact. No timers or emission through a gap.

Compare both fixed estimators with a common early signal. Always use 369
for the gate, including when the fallback is the three-completion table.
"""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path
import json
import os
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from transfer429 import require, safe, digest, a, fit, archive, Stream
from verify424c import train
from phase_short_memory424 import ShortMemory

SHIFTS = (None, 13)
NAMES = ('369', '369_code', '424', '424_code')
FIELDS = ('n','correct','excluded','gained','lost','new_excl','restored')
PIN = '503c8dde1cfdbb5b7a017cbcc6a700324469db04672c5a5bcabb924ed18951d5'


def inputs():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==a.PINS['r06.z'])
    for j,rec in enumerate(json.loads(zlib.decompress(raw))):
        if rec['split'] != 'held_out_test':
            continue
        lines = ([],[])
        for row in rec['rows']:
            op = a.operation(row)
            require(a.request(op)[0] == row[1])
            lines[('legit','agent').index(row[5])].append(((row[0], row[1], row[3]), op, row[4]))
        yield j, lines


def predict(source, table, short, line, shift):
    stream = Stream(source, table)
    lookup = short.cursor()
    early = False
    output = []
    for i, (_, op, code) in enumerate(line):
        base = stream.issue(i, *a.request(op))
        other = lookup.issue(i, op)
        output.append((base, 2 if early else base, other, 2 if early else other, early))
        visible = code if shift is None or (i+shift)%32 >= 4 else None
        stream.finish(visible)
        lookup.finish(visible)
        early = visible == 409 and base != 1
    return output


def freeze():
    require(a.BASE.drive.upper() == 'F:')
    source, table = fit()
    signature = digest([sorted((repr(k), m) for k, m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    mode, trained = train()
    prior = json.loads((HERE/'results424c.json').read_bytes())
    require(prior['seal'] == json.loads((HERE/'seal424c.json').read_bytes()))
    require(all(v == prior['training']['3'][k] for k,v in trained.items()))
    short = ShortMemory(3, {(past, op): 1 << q for (op, past), q in mode.items()})
    rows = []
    for key, lines in inputs():
        data = [[predict(source,table,short,line,s) for line in lines] for s in SHIFTS]
        rows.append((key, lines, data))
    require(len(rows) == 216)
    return rows, dict(records=len(rows), forecasts=digest([digest([key,data]) for key,_,data in rows]),
                      source=signature, short=digest(sorted((repr(k),v) for k,v in short.table.items())),
                      inputs=a.PINS, names=NAMES)


def score(rows):
    labelled, _ = archive(True)
    totals = defaultdict(lambda: defaultdict(Counter))
    by_record = defaultdict(lambda: defaultdict(Counter))
    for key, lines, forecasts in rows:
        truth = labelled[key]
        for sidx, tag in enumerate(('full', 'loss')):
            waiting = defaultdict(deque)
            changes = defaultdict(Counter)

            def add(tags, comparisons):
                for ix,(correct,excluded) in enumerate(comparisons):
                    base_correct,base_excluded = comparisons[ix - ix%2]
                    vals = (1,int(correct),int(excluded),int(correct and not base_correct),
                            int(base_correct and not correct),int(excluded and not base_excluded),
                            int(base_excluded and not excluded))
                    for group in tags:
                        k = tag+'/'+group
                        totals[k][NAMES[ix]].update(dict(zip(FIELDS, vals, strict=True)))
                        if ix%2 and group in ('all','switch','pairs','routine','diff'):
                            changes[k][NAMES[ix]] += int(correct)-int(base_correct)

            for side,(line, labels, output) in enumerate(zip(lines,truth,forecasts[sidx],strict=True)):
                prior = None
                for i,((route, op, status),(op2, code, q),masks) in enumerate(zip(
                        line,labels,output,strict=True)):
                    require((op,status)==(op2,code))
                    bit = 1 << q
                    point = tuple((mask==bit, not (mask & bit)) for mask in masks[:4])
                    early = masks[-1]
                    require(early == bool(i and labels[i-1][1] == 409 and output[i-1][0]!=1
                                          and (sidx==0 or (i+12)%32 >= 4)))
                    tags = ['all',f'q{q}']
                    if not side:
                        tags.append('routine')
                    elif not q:
                        tags.append('preparation')
                    if i and labels[i-1][1]==409:
                        tags.append('conflict')
                    if early:
                        tags.append('signal')
                    if prior is not None and prior!=q:
                        tags.extend(('switch',f'to_q{q}'))
                    prior = q
                    add(tags,point)
                    if not side:
                        waiting[route].append((op, point))
                    elif waiting[route]:
                        previous,other = waiting[route].popleft()
                        require(op==previous)
                        pairs = tuple((a and b, e or f) for (a,e),(b,f) in zip(point,other,strict=True))
                        add(['pairs']+(['diff',f'pair_q{q}'] if q else ['same']), pairs)
            for k,methods in changes.items():
                for m,delta in methods.items():
                    by_record[k][m].update(['more' if delta>0 else 'less' if delta<0 else 'equal'])
    for group,methods in totals.items():
        for ix in (1,3):
            current = methods[NAMES[ix]]
            base = methods[NAMES[ix-1]]
            require(current['n'] == base['n'])
            require(current['correct'] == base['correct'] + current['gained'] - current['lost'])
            require(current['excluded'] == base['excluded'] + current['new_excl'] - current['restored'])
    original = json.loads((HERE/'results424c.json').read_bytes())['groups']['full']['3/mode']
    for group,name in [('all','r06'), ('switch','r06_switch')]:
        require(all(totals['full/'+group]['424'][k]==v for k,v in original[name].items()))
    loss = json.loads((HERE/'loss429.json').read_bytes())['counts']
    for tag,s in [('full','full'), ('loss','13')]:
        for m in NAMES:
            for field in ('n','correct','excluded'):
                value = lambda k: totals[tag+'/'+k][m][field]
                require(sum(value('q'+str(q)) for q in range(6)) == value('all'))
                require(sum(value('to_q'+str(q)) for q in range(6)) == value('switch'))
                require(sum(value('pair_q'+str(q)) for q in range(1,6)) == value('diff'))
                require(value('same')+value('diff') == value('pairs'))
        for m,method in [('369','base'), ('369_code','code')]:
            counts = totals[tag+'/conflict'][m]
            require(counts['n']==130 and counts['correct']==loss[s]['all'][method+'_exact']
                    and counts['excluded']==loss[s]['all'][method+'_excluded'])
            require(totals[tag+'/signal'][m]['n']==loss[s]['all']['code_signal'])
    return dict(summary=totals, by_record=by_record)


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--forecast'], ['--write']))
    if os.name == 'nt':
        import ctypes
        require(ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1), 0x40))
    elif hasattr(os, 'nice'):
        os.nice(10)
    rows, seal = freeze()
    print(json.dumps(seal, sort_keys=True), flush=True)
    if sys.argv[1:] != ['--forecast']:
        require(seal['forecasts'] == PIN)
        doc = dict(seal=seal, **score(rows))
        path = HERE/'global429.json'
        if sys.argv[1:]:
            with path.open('x', encoding='utf8', newline='\n') as f:
                json.dump(doc, f, sort_keys=True, separators=(',', ':'))
                f.write('\n')
        require(digest(json.loads(path.read_bytes())) == digest(doc))
        print('Verified', len(doc['summary']), 'groups')
