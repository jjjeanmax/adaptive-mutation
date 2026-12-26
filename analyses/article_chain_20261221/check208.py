"""Verify the independently derived totals against the frozen scores."""
from pathlib import Path
import json
import sys
import verify208 as check

HERE = Path(__file__).parent


def compare(doc,report,seal):
    held = doc['held_out']
    expected = seal['holdout']
    def same(a,b):
        if a != b:
            raise ValueError('independent replication mismatch')
    for k,j in (('rows','rows'),('organizations_new','eligible_organizations'),
                ('organizations_overlap','overlap_organizations'),('cases','cases'),
                ('cases_new_orgs','eligible'),('cases_overlap','overlap_cases')):
        same(held[k],expected[j])
    same(held['labels'],report['coverage'])
    same(held['matched_pairs'],report['matched_pairs'])
    same(held['organizations_with_pairs'],report['matched_organizations'])
    same(held['organizations_binary'],report['risks']['full/balanced']['organizations'])
    columns = {'equal':'balanced','pooled':'pooled','equal_min2':'balanced_min2',
               'pooled_min2':'supported','leave_one_out':'robust'}
    for which in ('full','reduced','union'):
        for method,tag in columns.items():
            direct = report['verdicts'][which+'/'+tag]
            independent = held['verdicts'][which+'/'+method]
            for label,totals in independent.items():
                for v in ('TP','BP','uncertain'):
                    key = v if label in ('FP','unknown') or v=='uncertain' else (
                        'correct' if v==label else 'wrong')
                    same(direct[label].get(v,0),totals.get(key,0))
        if which=='union':
            continue
        direct = report['verdicts'][which+'/unseen/balanced']
        for label in held['labels']:
            same(sum(direct.get(label,{}).values()),held['missing'].get(which+'/'+label,0))
        binary = held['verdicts'][which+'/forced_equal']
        same(sum(d.get('correct',0) for d in binary.values()),
             report['risks'][which+'/balanced']['forced_correct'])


def verify(doc):
    read = lambda f: json.loads((HERE/f).read_bytes())
    compare(doc,read('score208.json')['summary'],read('sealed208.json'))
    print('Independent case and verdict counts match.')


if __name__ == '__main__':
    args = list(map(Path,sys.argv[1:]))
    if len(args)!=2:
        raise SystemExit('check208.py GUIDE_Test.csv GUIDE_Train.csv')
    data = check.reference(args[0])
    verify({'held_out':check.held_out(args[1],data)})
