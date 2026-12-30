"""Post-hoc diagnostics of sealed 341M predictions. No network or execution of requests."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import trial341m as source

SHA = '9a131c2639666c0487bf6bf88b71bb00d72cb9c6ba307d5b71dae55ea40cb97a'
DEPTHS = (32, 16, 8, 4, 2, 1, 0)
METHODS = ('archive', 'plan', 'drop_opened', 'past_X', 'any_X')
DEST = HERE / 'shift342.json'


def check(condition):
    if not condition:
        raise ValueError('inconsistent observation, score or input pin')


def contexts(current, past):
    for n in DEPTHS:
        if n <= len(past):
            yield (current, tuple(past[-n:]) if n else ())


def region(counts):
    levels = sorted(counts, key=counts.get, reverse=True)
    bits = mass = 0
    for j, phase in enumerate(levels):
        mass += counts[phase]
        bits |= 1 << phase
        if (20 * mass >= 19 * sum(counts.values()) and
                (j+1 == len(levels) or counts[phase] > counts[levels[j+1]])):
            return bits
    raise ValueError('missing labels')


def tables():
    # Two independent reconstructions. The second keeps the observable O=200
    # within the previous 32 responses, but drops the persistent Boolean.
    full, drop = defaultdict(Counter), defaultdict(Counter)
    training = Counter()
    for _, group in source.scenario('lab02-341-fit', 'plan'):
        for case, _ in group:
            past, opened = [], False
            for op, code, phase in case:
                for key in contexts(op, past):
                    full[opened, key][phase] += 1
                    drop[key][phase] += 1
                training[f'q{phase}/opened={int(opened)}'] += 1
                past.append((op, code))
                opened |= (op, code) == ('O', 200)
    def prune(table):
        return {key:region(c) for key,c in table.items() if sum(c.values()) >= 12}
    return prune(full), prune(drop), training


def count(row, bits, phase):
    row['n'] += 1
    row['excluded'] += int(not bits & (1 << phase))
    row['exact'] += int(bits == (1 << phase))


def groups(rows):
    # Trie of full feature prefixes. Integer states are equality classes, not
    # truncated hashes. Fitting and selection never read this structure.
    trie = {}
    seen = defaultdict(Counter)
    while True:
        item = yield
        if item is None:
            break
        dataset, case = item
        node = 0
        for op, status, phase in case:
            if phase <= 2:
                seen[node, op][dataset, phase] += 1
            edge = (node, op, status)
            node = trie.setdefault(edge, len(trie) + 1)
    depths = [0] * (len(trie) + 1)
    for (node, _, _), child in trie.items():
        depths[child] = 1 + depths[node]
    for q in (1, 2):
        for origin, target in (('old','old'), ('old','plan'), ('plan','old'), ('plan','plan')):
            key = f'{origin}/q{q} vs {target}/q0'
            row = Counter()
            starts = {}
            best = None
            for (node, op), counter in seen.items():
                x, y = counter[origin,q], counter[target,0]
                if x and y:
                    row.update(prefixes=1, actions_q=x, actions_q0=y, min_single_errors=min(x,y))
                    if node == 0:
                        starts[op] = dict(actions_q=x, actions_q0=y)
                    if node == trie.get((0,'C',401)) and op == 'C':
                        starts['after_C401_C'] = dict(actions_q=x, actions_q0=y)
                    probe = (depths[node], min(x,y), x+y, op, x, y)
                    if best is None or probe > best:
                        best = probe
            example = None
            if best:
                n, _, _, op, x, y = best
                example = dict(previous=n, current=op, actions_q=x, actions_q0=y)
            rows[key] = dict(totals=dict(row), longest=example, early=starts)


def score():
    raw = source.DEST.read_bytes()
    check(sha256(raw).hexdigest() == SHA)
    data = json.loads(zlib.decompress(raw))
    check(data['pins'] == source.pins())
    full, drop, training = tables()
    totals, diag, record = (defaultdict(Counter) for _ in range(3))
    statuses, q0_only = Counter(), Counter()
    boundary = defaultdict(Counter)
    conflicts = {}
    lookup = groups(conflicts)
    next(lookup)
    checked = 0
    for (family, cell, forecasts), (sf, sc, lines) in zip(data['rows'],source.batches(),strict=True):
        check((family,cell)==(sf,sc))
        if family == 'pair':
            continue
        name = family if family=='old' else family + '/' + cell.split('/')[0]
        current = defaultdict(Counter)
        for line, (text, (case, _)) in enumerate(zip(forecasts, lines, strict=True)):
            buf = bytes.fromhex(text)
            check(len(buf) == 5 * len(case))
            past, opened, signal, any_x = [], False, False, False
            # Only a retrospective stratification by stage. Never read by model.
            runs, previous = Counter(), None
            if family in ('old', 'plan'):
                lookup.send((family,case))
            for j, (op, code, phase) in enumerate(case):
                archive, plan = buf[5*j+1:5*j+3]
                keys = tuple(contexts(op,past))
                check(plan == next((full[opened,k] for k in keys if (opened,k) in full),63))
                checked += 1
                ablated = next((drop[k] for k in keys if k in drop),63)
                chosen = archive if signal else plan
                if phase != previous:
                    runs[phase] += 1
                    previous = phase
                choices = archive,plan,ablated,chosen,archive if any_x else plan
                for method, bits in zip(METHODS,choices,strict=True):
                    count(current[method,phase],bits,phase)
                    count(totals[f'{name}/{method}/q{phase}'],bits,phase)
                    if family=='old' and phase==0:
                        part = ('first' if j==0 else 'later') if line else 'legit'
                        count(boundary[f'{method}/{part}'],bits,phase)
                if op=='X':
                    statuses[f'{name}/q{phase}/{code}'] += 1
                if family=='old' and phase in (1,2):
                    root=f'q{phase}'
                    for attr in ('first_run' if runs[phase]==1 else 'later_run',
                                 'first_cycle' if runs[1]==1 else 'later_cycle',
                                 'after_open' if opened else 'before_open',
                                 'past_X' if signal else 'no_past_X', 'op/'+op,
                                 cell+'/'+('after' if opened else 'before')):
                        count(diag[f'{root}/{attr}'],plan,phase)
                    if opened:
                        count(diag[f'{root}/after_drop'],ablated,phase)
                        count(diag[f'{root}/after_select'],chosen,phase)
                        count(diag[f'{root}/after_archive'],archive,phase)
                    if plan == 1:
                        q0_only[f'{root}/to_q0']+=1
                # The current response becomes available only for the next operation.
                past.append((op,code))
                opened |= (op,code)==('O',200)
                signal |= (op=='X' and code in (401,409))
                any_x |= op=='X'
        for method in METHODS:
            present = [v for (k,_),v in current.items() if k==method]
            passed = all(5*v['exact']>=4*v['n'] and 20*v['excluded']<=v['n'] for v in present)
            record[f'{name}/{method}'].update(records=1,full=int(len(present)==6),
                                          passed=int(passed and len(present)==6))
    next(lookup, None)  # close the diagnostic trie and aggregate
    check(source.pins()==data['pins'] and sha256(source.DEST.read_bytes()).hexdigest()==SHA)
    return {'sha256': SHA, 'reconstructed_plan_answers': checked, 'train': training,
            'old_plan_breakdown':diag, 'old_plan_q0_only':q0_only, 'old_q0_by_line':boundary,
            'x_status':statuses, 'prefix_conflicts':conflicts, 'scores':totals, 'records':record}


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    text = json.dumps(score(),ensure_ascii=False,indent=2,sort_keys=True)+'\n'
    if sys.argv[1:]:
        DEST.write_text(text,encoding='utf-8',newline='\n')
    check(DEST.read_text('utf-8')==text)
    print(sha256(text.encode()).hexdigest())
