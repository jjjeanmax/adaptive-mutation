"""One retrospective external replay on GUIDE v2. No event or model export.

Reads the pinned archive in memory. Individual estimates stay in RAM until
the forecast digest is recorded in Git. --verify checks an existing result.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import gc
import json
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture393d import (GRADE, KEY, LABELS, SOURCE, fetch, first, git, grades, np,
                         pl, require, save, table)
from capture400 import inputs
from capture420 import AK, USER, missing_accounts
from phase_case_competing430 import ContextFit, History
from score430 import evaluate, NAMES

SEAL, SCORED = 'seal430.json', 'results430.json'
require(tuple(NAMES) == ('full', 'presence', 'frequency', 'gap', 'last', 'unordered',
                         'ordered', 'loss', 'delay', 'loss_ref', 'delay_ref'), 'order')


def observations(df, dummy, stress):
    grouped, meta, _, audit = first(df.select(SOURCE))
    require(audit['multi_time'] == audit['missing_key_or_stamp'] == 0, 'clock')
    events = df.with_columns(pl.col('Timestamp').str.slice(0, 19).str.strptime(
        pl.Datetime, '%Y-%m-%dT%H:%M:%S').dt.epoch('s').alias('sec'))
    # Exactly one valid code and no unidentified User row in the alert.
    person = pl.col('EntityType') == 'User'
    who = pl.col(USER).filter(person)
    valid = who.is_not_null() & ~who.is_in(dummy)
    rows = (events.group_by(AK+['sec'])
            .agg(pl.col('DetectorId').unique(), who.n_unique().alias('users'),
                 valid.all().alias('complete'), who.first().alias(USER))
            .with_columns(pl.when((pl.col('users') == 1) & pl.col('complete'))
                          .then(pl.col(USER)).otherwise(None).cast(pl.Int64).alias('user'))
            .select('OrgId','sec','AlertId','DetectorId','user')
            .sort(['OrgId','sec','AlertId']))
    require(rows.height == audit['alerts'], 'independent history')
    audit['with_account'] = rows.height - rows['user'].null_count()
    locations = defaultdict(list)
    for i, ids in enumerate(grouped.select(AK).iter_rows()):
        locations[ids].append(i)
    slots = [None]*grouped.height
    for org, orgrows in groupby(rows.iter_rows(), key=lambda row: row[0]):
        histories = [History()]
        if stress:
            histories.extend([History(omit_period=5), History(lag=86400)])
        for stamp, bundle in groupby(orgrows, key=lambda row: row[1]):
            batch = list(bundle)
            require(all(len(r[3]) == 1 for r in batch), 'mixed detector')
            visible = tuple((r[3][0], r[4]) for r in batch)
            prior = zip(*(w.before(stamp, visible) for w in histories), strict=True)
            for raw, states in zip(batch, prior, strict=True):
                for i in locations.get((org,raw[2]), ()):
                    require(slots[i] is None, 'duplicate history')
                    slots[i] = (stamp,raw[4],states)
    require(all(v is not None for v in slots), 'unmatched history')
    return grouped, meta, audit, slots


def collect(archive):
    train = table(archive, 'train', SOURCE+[USER, GRADE]).filter(pl.col('OrgId') % 5 != 0)
    dummy = missing_accounts(train)
    grouped, meta, training, history = observations(train, dummy, False)
    meta = meta.join(grades(train), on=KEY).sort(KEY)
    train_orgs = set(meta['OrgId'])
    del train
    gc.collect()
    fit = [ContextFit(), ContextFit()]
    fitted = [0,0]
    for row, batch in inputs(history, grouped, meta):
        if not row[4]:
            continue
        data = [(a, v[2][0]) for a,v in batch]
        for j in range(2):
            if j and row[3]:
                continue
            fit[j].add(data, row[4])
            fitted[j] += 1
    models = [est.freeze() for est in fit]
    del fit, grouped, meta, history
    gc.collect()
    require(fitted == [599327,429359], 'training counts')
    print('training totals', fitted, flush=True)
    test = table(archive, 'test', SOURCE+[USER]).filter(pl.col('OrgId') % 5 == 0)
    grouped, meta, held, history = observations(test, dummy, True)
    require(not train_orgs.intersection(meta['OrgId']), 'organization overlap')
    require(held['first_ties'] == 0 and meta.height == 46650 and held['organizations'] == 889,
            'changed cohort')
    del test
    gc.collect()
    x = np.empty((2, meta.height, len(NAMES), 3), dtype='<f8')
    signs, audit = [], Counter()
    h, extra = sha256(), sha256()
    for i, (_, batch) in enumerate(inputs(history, grouped, meta)):
        (a, (second, user, states)), = batch
        current, loss, delay = (v[0] for v in states)
        details = tuple(v[1] for v in states)
        base = a.keys()[3]
        require(base and (current is None) == (user is None), 'missing base or wrong binding')
        signs.append((base,user,second,current))
        h.update(json.dumps((base,user,second,(current,loss,delay)),separators=(',',':')).encode('ascii')+b'\n')
        extra.update(json.dumps(details,separators=(',',':')).encode('ascii')+b'\n')
        if current is not None:
            audit['with_account'] += 1
            if current[1] > 0:
                audit['has_history'] += 1
                _, low, high, order = details[0]
                audit['both'] += int(high != 4)
                audit['neither'] += int(low == 4)
                audit['tied_both'] += int(high != 4 and order == 0)
                audit['same_bin_distinct'] += int(low == high and order != 0)
                audit['user_latest'] += int(order == 1)
                audit['detector_latest'] += int(order == -1)
                audit['loss_changed'] += int(details[0] != details[1])
                audit['delay_changed'] += int(details[0] != details[2])
        for j, model in enumerate(models):
            q, omit, lag = (model.predict(a, frame) for frame in states)
            x[j,i] = (*q, omit[-1], lag[-1], omit[2], lag[2])
    require(np.isfinite(x).all() and (x>=0).all() and
            np.allclose(x.sum(axis=3),1,atol=1e-12,rtol=0), 'probabilities')
    stats = dict(train=training, fitted=fitted, held=held, fillers=len(dummy),
                 audit=dict(audit), inputs=h.hexdigest(), detail=extra.hexdigest())
    old = json.loads(git('show','HEAD:./seal420.json'))
    require(all(stats[k] == old['inputs'][k] for k in ('train','held','inputs','fillers','fitted')),
            'changed 420 input')
    require(proof(meta, signs, x, stats)['matched'] == old['matched'], 'matching changed')
    return meta, signs, x, stats


def proof(meta, signs, x, stats):
    return dict(classes=list(LABELS), methods=list(NAMES), inputs=stats,
                keys=sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest(),
                matched=sha256(json.dumps(signs,separators=(',',':')).encode('ascii')).hexdigest(),
                forecasts=sha256(x.tobytes()).hexdigest())


def main(verify):
    if not verify:
        require(not any((HERE/p).exists() for p in (SEAL,SCORED)), 'refuse overwrite')
    files = ['PLAN430.md','score430.py','capture430.py','seal420.json','results420.json','PLAN420.md','capture420.py','score420.py','capture400.py','capture393d.py',
             'score393d.py','results393d.json','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_case_competing430','phase_case_specificity420','phase_case_specificity_fit420','phase_case_profile')]
    for name in files:
        f = HERE/name
        path = f.resolve().relative_to(HERE.parents[1]).as_posix()
        require(f.read_bytes().replace(b'\r\n',b'\n') == git('show','HEAD:'+path), name)
    with fetch() as archive:
        meta, signs, x, stats = collect(archive)
        payload = proof(meta, signs, x, stats)
        if not verify:
            save(SEAL, dict(program=git('rev-parse','HEAD').decode().strip(), **payload))
            print('sealed', stats['held']['incidents'], flush=True)
            for _ in range(1200):
                result = subprocess.run(['git','show','HEAD:./'+SEAL],
                                        cwd=HERE,capture_output=True)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise TimeoutError('no matching seal')
        seal = json.loads(git('show','HEAD:./'+SEAL))
        require(all(seal[k] == v for k,v in payload.items()), 'seal mismatch')
        labels = grades(table(archive,'test',KEY+[GRADE]).filter(pl.col('OrgId') % 5 == 0))
        outcome = evaluate(meta, signs, x, labels)
        require(proof(meta, signs, x, stats) == payload, 'forecasts changed')
        if verify:
            require(json.loads(git('show','HEAD:./'+SCORED)) == outcome, 'score mismatch')
        else:
            save(SCORED, outcome)
        print('verified' if verify else 'scored', meta.height)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']), '--collect or --verify')
    main(sys.argv[1:] == ['--verify'])
