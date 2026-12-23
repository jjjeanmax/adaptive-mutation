"""Passive check of 90da066 using the same private journal copies as v35/v36.

Run with Python -I -S -B. Only local Git objects are used. The pinned
helper loads literal constants and the standalone scorer, never the stand.
"""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from types import ModuleType, SimpleNamespace

REV = '90da0660f02b0a7e734b2bfa4845433ca8265459'
HELPER = '14cd12037f695e5ab583eb493b529135f55793a1a757a677776bf51be44b1f63'
SCORER = '89636c5ef93048016ac26b9310fea79be1a0a78f098512ea756c686190be446f'
REPORTS = '53312810b42e9f6054f63b093f7f6d95220fc02dd937012e579c551c7f26e1a6'
FRESH = '9e29d230f56aaa0fdb69b392d4e1e40f75b557de5da4b4b22fff2f80f7e5ff7e'


def replay():
    path = Path(__file__).with_name('verify_claude_v36.py')
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if sha256(raw).hexdigest()!=HELPER:
        raise ValueError('v36 helper')
    ref = ModuleType('v36')
    ref.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), vars(ref))
    # Bind this private instance of the v36 readers to the new report pins.
    ref.NEW, ref.FRESH = REV, FRESH
    v, base = ref.helpers()
    v.SCORERS[REV], v.REPORTS[REV] = SCORER, REPORTS
    files = base.snapshot(REV, None)
    pins = SimpleNamespace(ROOT=base.ROOT, PREFIX=base.PREFIX, COMMON=ref.COMMON)
    evaluate = v.scorer(pins, files, REV)
    wire = v.originals(base, REV, files, evaluate)
    fresh, expected = ref.fresh(base)
    ref.require(all(expected[k]==x for k,x in evaluate(deepcopy(fresh)).items()), '3.2 report')

    # The last two controls differ only by presence of a later service's
    # journal. This clock is registered after the final block has ended.
    missing = ref.test_case(fresh, 'missing_late_service')
    present = deepcopy(missing)
    extra = 'service-abcdef012345'
    service, = [rows for name,rows in present.items() if name.startswith('service-')]
    present[extra+'.jsonl'] = [dict(r,clock_id=extra) for r in service]

    def check(name, data, control, early, archive, outcome, issue=None, localised=0):
        result = evaluate(data)
        pair, = [p for p in result['pairs'] if p['control']==control]
        tasks = [r for r in result['tasks'] if r['control']==control]
        counts = [ref.before_block(data,p) for p in result['pairs']]
        s = result['service_confirmation']
        ref.require(early==sum(k for k,n in counts)==s['ok_requests_confirmed_once'], name)
        ref.require(archive==base.confirmed(data)[0]==s['archive_rule']['ok_requests_confirmed_once'], name)
        ref.require(pair['pair_outcome']==outcome, name)
        ref.require(len(tasks)==2 and sum(t['break_localised'] is True for t in tasks)==localised, name)
        issues = {r['kind'] for r in result['integrity']['failures']}
        ref.require(issues==({issue} if issue else set()), name)
        print(control, name, outcome, 'localised', localised, 'before block', ref.before_block(data,pair),
              'all blocks', early, 'archive', archive, 'issue', issue)

    check('original', wire, 'W1', 68, 68, 'success')
    check('old hello', v.shifted(wire,'delayed_hello'), 'W1', 68, 68, 'unknown')
    check('late registration', v.shifted(wire,'late_registration'), 'W1', 0, 68, 'unknown', 'service_answer')
    check('original', fresh, 'C3', 503, 503, 'success')
    check('new probe', ref.test_case(fresh,'valid_probe'), 'C3', 503, 503, 'success', localised=2)
    check('old hello', ref.test_case(fresh,'delayed_hello'), 'C3', 503, 503, 'unknown')
    check('old reply', ref.test_case(fresh,'old_reply'), 'C4', 503, 503, 'unknown', 'liveness')
    check('late registration', ref.test_case(fresh,'late_registration'), 'C3', 0, 503, 'unknown', 'service_answer')
    check('after C3', ref.test_case(fresh,'after_C3'), 'C3', 287, 503, 'unknown', 'service_answer')
    check('later service with journal', present, 'C3', 503, 0, 'success')
    # Remaining archive-wide integrity effect. A causal C3 result would
    # stay unchanged across these two copies with identical C3 prefixes.
    check('later service without journal', missing, 'C3', 503, 503, 'unknown', 'service_journal_missing')

    # Even without a new service, one repeated confirmation *in C4*
    # affects the earlier pair. No C3 response was lost or duplicated.
    repeated = deepcopy(fresh)
    block = next(p['block'] for p in expected['pairs'] if p['control']=='C4')
    rid = next(r['request_id'] for log in repeated.values() for r in log
               if r['event']=='request' and r['block']==block and r['status']=='ok')
    journal, = [rows for name,rows in repeated.items() if name.startswith('service-')]
    i, = [i for i,r in enumerate(journal) if r.get('request_id')==rid]
    journal.insert(i, dict(journal[i]))
    for j,r in enumerate(journal,1):
        r['seq'] = j
    check('C4 duplicate', repeated, 'C3', 502, 502, 'unknown', 'service_answer')


if __name__ == '__main__':
    replay()
