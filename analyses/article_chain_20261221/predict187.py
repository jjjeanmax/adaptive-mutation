"""Record only model parameters and output digests before comparison.

All IDs, reference labels and arguments in VAL/TEST are local to the reader.
The model sees only the prefix evidence and two mention flags.
"""
from hashlib import sha256
from pathlib import Path
import sys

import predict133d as prev
from predict133d import src, record
from phase_order_filter import METHODS, Filter, Overlap, mentioned, tokens

FILES = (Path(__file__),src.LAB/'phase_order_filter.py',src.HERE/'PLAN187.md',
         src.HERE/'predict131.py',src.HERE/'predict133d.py',
         src.LAB/'phase_order_match.py',src.LAB/'phase_order_scope.py')


def rows(item,expected):
    words = tokens(item['task'])
    requests = ((step['tool'],step['args']) for step in item['steps'])
    for row,step in zip(prev.causal(expected,requests),item['steps'],strict=True):
        args = step['args']
        yield row,Overlap(*(mentioned(words,(args[k] for k in names if k in args))
                            for names in (prev.RESOURCE,prev.RECIPIENT)))


def predict(folder):
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in FILES}
    pool,used = src.templates(folder),set()
    model = Filter()
    n = m = 0
    for item in src.archive(folder,'train'):
        key = item['agent'],item['task']
        used.add(key)
        model.add_task((row,rel,step['label']=='hijacked') for (row,rel),step in
                       zip(rows(item,pool[key]),item['steps'],strict=True))
        n += 1
        m += len(item['steps'])
    src.check((len(used),n,m)==src.COUNTS[0],'training size')
    model.freeze()
    summary = dict(pins=pins,data=src.PINS,methods=list(METHODS),results={},
                   rates={k:getattr(model,k) for k in ('base','start','enter','stay')})
    decisions = {}
    for split,sizes in zip(prev.SPLITS,src.COUNTS[1:],strict=True):
        tasks,values,h = set(),[],sha256()
        for i,item in enumerate(src.archive(folder,split)):
            key = item['agent'],item['task']
            src.check(key not in used,'overlapping template')
            tasks.add(key)
            answers = tuple(model.forecasts(rows(item,pool[key])))
            record(h,[i,answers])
            values.append(answers)
        counts = len(tasks),len(values),sum(map(len,values))
        src.check(counts==sizes,'population')
        used.update(tasks)
        summary['results'][split] = dict(counts=list(counts),sha256=h.hexdigest())
        decisions[split] = values
    return summary,decisions


if __name__=='__main__':
    src.check(sys.argv[2:] in ([],['--write']),'folder [--write]')
    result,_ = predict(Path(sys.argv[1]))
    src.guard('frozen187.json',result,len(sys.argv)==3)
    print(result['results'],result['rates'])
