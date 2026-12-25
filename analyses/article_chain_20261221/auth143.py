"""Audit only two public feature tables. Never read or publish request logs."""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import csv
import sys
from request139 import digest, check, save

FILES = {'semantic_features.csv':'a8554c29154d144bae063da38259e80d7f3bd7777ab70842cd9e614ef6240730',
         'simple_features.csv':'72977977ba3bda0ad35f7443aac0e5e374eded523eecf95384921d8d63fb8394'}


def rows(root,name):
    f = root/name
    check(digest(f)==FILES[name])
    data = {}
    with f.open('r',encoding='utf-8-sig',newline='') as stream:
        for record in csv.DictReader(stream):
            key = record.pop('ID')
            check(key and key not in data and record['ROBOT'] in ('0','1'))
            data[key] = record
    return data


def summarize(cells):
    both = [c for c in cells.values() if len(c)==2]
    n = sum(c.total() for c in cells.values())
    return dict(n=n,distinct=len(cells),mixed=len(both),
                mixed_sessions=sum(c.total() for c in both),
                mixed_by_label=[sum(c[k] for c in both) for k in ('0','1')],
                min_wrong=sum(min(c.values()) for c in both),
                max_right=sum(max(c.values()) for c in cells.values()))


def audit(root):
    semantic,basic = [rows(root,name) for name in FILES]
    check(basic.keys()==semantic.keys() and len(basic)==67352)
    methods = ('GET_METHOD','POST_METHOD','HEAD_METHOD','OTHER_METHOD')
    status = tuple('HTTP_RESPONSE_'+str(i)+'XX' for i in range(2,6))
    counts = ('NUMBER_OF_REQUESTS',)+methods
    sets = {'methods':methods,'count_methods':counts,'count_methods_status':counts+status,
            'semantic':tuple(k for k in next(iter(semantic.values())) if k!='ROBOT')}
    cells = {key:defaultdict(Counter) for key in sets}
    types = defaultdict(Counter)
    for key,x in basic.items():
        y = semantic[key]
        label = x['ROBOT']
        check(label==y['ROBOT'])
        k = int(x['NUMBER_OF_REQUESTS'])
        check(k>0)
        types[label]['n'] += 1
        types[label]['requests'] += k
        types[label]['only_get'] += int(Decimal(x['GET_METHOD'])==1)
        types[label]['only_get_ok'] += int(Decimal(x['GET_METHOD'])==1 and
                                             Decimal(x[status[0]])==1)
        for tag,columns in sets.items():
            src = y if tag=='semantic' else x
            vector = tuple(src[c] for c in columns)
            check(all(vector))
            cells[tag][vector][label] += 1
    return dict(dataset='10.5281/zenodo.3477932',files=FILES,classes=types,fields=sets,
                collisions={k:summarize(x) for k,x in cells.items()})


if __name__=='__main__':
    save('auth143',audit(Path(sys.argv[1])),sys.argv[2:])
