"""Replay the two frozen models on ordered server groups, without client labels."""
from collections import Counter
from itertools import groupby
import json
from pathlib import Path
import sys

from capture222 import HERE, a, check, MODES, MODEL, encode, verify_or_write
from fit222b import MODEL as CONTROL
import measure138 as m
from phase_request_handler_history import handler
from phase_request_handler_lineage import Request, Finish, Lineage, VIEWS

SEAL = HERE/'sealed222c.json'
METHODS = tuple(f'{prefix}_{view}_{cut}' for prefix in ('kind','masked')
                for view in VIEWS for cut in ('fixed','common'))


def pins():
    paths = (Path(__file__),HERE/'PLAN222C.md',HERE/'measure138.py',m.PUBLIC,MODEL,CONTROL,
             a.LAB/'phase_request_handler_history.py',a.LAB/'phase_request_handler_lineage.py',
             a.LAB/'phase_request_history.py',a.LAB/'phase_request_two_lines.py')
    return {f.name:a.c.digest(f) for f in paths}


def replay(rows,i,mode,models,renamed=False):
    tracks = [Lineage(model) for model in models]
    codes = {}
    loss = iter(m.losses(len(rows),mode.removeprefix('both_'),i))
    result = bytearray()
    stats = Counter()
    def alias(k):
        return k if not renamed else str(codes.setdefault(k,len(codes)))
    for at,items in groupby(rows,lambda t:t[0]):
        qs = []
        masked = []
        returns = []
        new = set()
        for _,(token,before,(service,path),verb),(after,response) in items:
            absent = next(loss)
            if renamed and path.startswith(('/items/','/relay/')):
                path = path.rsplit('/',1)[0]+'/replacement'
            kind = 0 if absent and mode.startswith('both_') else handler(verb,path)
            idx = codes.setdefault(('service',service),len(codes))
            before,after = alias(before),alias(after)
            q = Request(alias(token),before,verb,10000-idx if renamed else idx,kind)
            qs.append(q)
            masked.append(q._replace(kind=int(bool(kind))))
            returns.append(Finish(q.request,after,None if absent else response))
            stats['new_in_group'] += int(before in new)
            stats['new_with_history'] += int(bool(tracks[0].live) and before not in tracks[0].live)
            if after!=before:
                new.add(after)
        answers = [t.issue(at,tuple(group)) for t,group in zip(tracks,(qs,masked),strict=True)]
        for col in zip(*answers,strict=True):
            for entry in col:
                result.extend(entry)
        for t in tracks:
            check(t.commit(tuple(returns)))
        stats['groups'] += 1
        stats['queries'] += len(qs)
    check(len(result)==len(METHODS)*len(rows))
    return bytes(result),stats


def freeze(root):
    stamp = pins()
    models = [json.loads(p.read_bytes()) for p in (MODEL,CONTROL)]
    jobs,totals = {},Counter()
    for i,rec in enumerate(m.source(root)):
        rows = m.incoming(rec)
        for mode in MODES:
            raw,stats = replay(rows,i,mode,models)
            check((raw,stats)==replay(rows,i,mode,models,True))
            if mode=='clean':
                totals.update(stats)
            packed = encode(raw)
            packed[1] = len(rows)
            jobs[f'{i}/{mode}'] = packed
    check(len(jobs)==60 and totals['queries']==6088 and pins()==stamp)
    return dict(pins=stamp,jobs=jobs,methods=list(METHODS),counts=totals,renumbered=True)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(result['counts'],verify_or_write(SEAL,result,len(sys.argv)==3))
