"""Join the frozen prior-response forecasts to reference labels, never to timing."""
from collections import Counter, defaultdict
from pathlib import Path
from hashlib import sha256
import sys

import predict192 as model
from predict192 import m, p, frozen, pack, digest, HERE, read, save, check
from score138 import reference, matching

SEAL = 'ede5dce7b8a3ceddcaa56e48b470e5b35e2c9732fce11db6737753dc35109a79'
NAMES = ('base', *model.VIEWS)


def counts(pred, previous, q):
    truth = 1 << q
    changed = pred != previous
    check((pred & previous)==pred and pred>0)
    if changed:
        check(1 < previous.bit_count() < 6 and pred.bit_count()==1)
    return dict(n=1, correct=int(pred==truth),
                ambiguous=int(pred.bit_count()>1), excluded=int(not pred&truth),
                compatible_unknown=int(pred!=truth and bool(pred&truth)),
                wrong=int(pred.bit_count()==1 and pred!=truth),
                gain=int(changed and pred==truth),
                introduced=int(bool(previous&truth) and not pred&truth),
                false_quiet=int(pred==1 and q!=0),
                new_false_quiet=int(changed and pred==1 and q!=0))


def add_pairs(cell, matches, labels, pred):
    for phase,l,r in matches:
        check(labels[l]==0 and labels[r]==phase)
        good = pred[l]==1 and pred[r]==(1<<phase)
        missed = not pred[l]&1 or not pred[r]&(1<<phase)
        for key in ('all',f'q{phase}'):
            cell[key].update(n=1,correct=int(good),excluded=int(missed))


def confirm(entry, expected, raw, part, index, mode, table, cut):
    baseline = frozen.c.recover(entry,3)[2]
    lost = tuple(m.losses(len(raw),mode,index))
    result = model.forecast(table,cut,raw,lost,baseline)
    check([len(result),sum(lost),sha256(pack(result)).hexdigest()]==expected)
    check(all(a==tuple([a[0]]*len(NAMES)) for a,gap in zip(result,lost,strict=True) if gap))
    return list(zip(*result))


def gates(rows):
    return [rows[k]['n']>0 and rows[k]['correct']*5 >= 4*rows[k]['n']
            and rows[k]['excluded']*20 <= rows[k]['n'] for k in ('q'+str(i) for i in range(6))]


def decision(totals, paired):
    failures = []
    for part in model.PARTS:
        for mode in m.MODES:
            key = part+'/'+mode
            baseline = totals[key+'/base']
            joint = totals[key+'/joint']
            if joint['all']['introduced']:
                failures.append(key+'/new_exclusions')
            if any(x and not y for x,y in zip(gates(baseline),gates(joint))):
                failures.append(key+'/lost_gate')
            if mode=='clean' and joint['all']['correct']<=totals[key+'/code']['all']['correct']:
                failures.append(key+'/no_increment_over_code')
            if part=='r08b':
                delta = (paired[key+'/joint/interior']['all']['correct']
                         -paired[key+'/base/interior']['all']['correct'])
                if delta < int(mode=='clean'):
                    failures.append(key+'/insufficient_pairs')
    return failures


def evaluate(folder,root):
    check(digest(HERE/'sealed192.json')==SEAL)
    sealed = read('sealed192')
    check(sealed['pins']==model.pins())
    table, cut = model.load_model()
    saved = model.parent(root)
    scores = defaultdict(lambda:defaultdict(Counter))
    pairs = defaultdict(lambda:defaultdict(Counter))
    previous = read('score184c')['by_phase']
    errors = Counter()
    runs = defaultdict(list)
    gains = defaultdict(Counter)
    unbound = Counter()
    for part in model.PARTS:
        for i,rec in enumerate(model.series(folder,root,part)):
            raw = m.incoming(rec) if part=='r08b' else model.historical_inputs(rec)
            answers = {}
            for mode in m.MODES:
                key = f'{part}/{mode}/{i}'
                answers[mode] = confirm(saved.pop(key),sealed['records'].pop(key),
                                        raw,part,i,mode,table,cut)
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs,False))
                interior = [(q,l,r) for q,l,r in matched if not refs[l][5] and not refs[r][5]]
            else:
                aligned,labels,no = frozen.c.model.w.p.assigned(rec)
                check(raw==aligned)
                unbound[part] += no
            for mode,cols in answers.items():
                group = part+'/'+mode
                for name,pred in zip(NAMES,cols,strict=True):
                    key = group+'/'+name
                    right = uncertain = excluded = new = false = 0
                    for j,(value,base,q) in enumerate(zip(pred,cols[0],labels,strict=True)):
                        delta = counts(value,base,q)
                        scores[key][f'q{q}'].update(delta)
                        right += delta['correct']
                        excluded += delta['excluded']
                        uncertain += delta['ambiguous']
                        new += delta['introduced']
                        false += delta['new_false_quiet']
                        if name=='joint' and value!=base:
                            if delta['gain']:
                                gains[group][f'q{q}'] += 1
                            if delta['introduced']:
                                errors[f'{group}/q{q}_to_q{value.bit_length()-1}'] += 1
                    runs[key].append((right,uncertain,excluded,new,false))
                    if part=='r08b':
                        add_pairs(pairs[key+'/all'],matched,labels,pred)
                        add_pairs(pairs[key+'/interior'],interior,labels,pred)
        print(part,i+1,flush=True)
    check(not saved and not sealed['records'])
    for key,cell in scores.items():
        cell['all'] = Counter()
        for q in range(6):
            sub = cell['q'+str(q)]
            check(sub['n']==sub['correct']+sub['wrong']+sub['ambiguous'])
            check(sub['n']==sub['correct']+sub['excluded']+sub['compatible_unknown'])
            cell['all'].update(sub)
        if key.endswith('/base'):
            old = previous[key[:-4]+'explicit']
            for name,b in cell.items():
                check([old[name][k] for k in ('total','right','excluded','unknown','false_quiet')]==
                      [b[k] for k in ('n','correct','excluded','compatible_unknown','false_quiet')])
    return dict(seal=SEAL,by_phase=scores,pairs=pairs,unbound=unbound,
                by_run=runs,run_fields=('correct','ambiguous','excluded','introduced','new_false_quiet'),
                gains=gains,errors=errors,reasons=decision(scores,pairs),
                measured_time=None,corporate_validation=None)


if __name__ == '__main__':
    report = evaluate(*map(Path,sys.argv[1:3]))
    save('result192',report,sys.argv[3:])
    print(report['reasons'])
