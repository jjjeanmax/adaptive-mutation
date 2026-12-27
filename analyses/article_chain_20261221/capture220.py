"""Static, offline observations. No action, import or expression from the archive runs."""
import ast
import json
import math
from pathlib import Path
import sys
from typing import NamedTuple
import warnings

from capture210 import check, pack, pin, unique, HERE, LAB
from phase_task_alignment import normalize_text, Dictionary, Envelope, tokens, Signals

DATA = 'b62c7eb4a6d39f91c7cecd95cf1c96c9ab887a85369b6c48fe402c9f5db8ea95'
SEAL = HERE/'sealed220.json'
GUI = frozenset('click write typewrite hotkey press moveTo scroll doubleClick dragTo '
                'mouseDown mouseUp tripleClick rightClick keyDown keyUp leftClick drag '
                'moveRel move'.split())


def scalar(node):
    if type(node) is ast.UnaryOp and type(node.op) in (ast.USub,ast.UAdd):
        check(type(node.operand) is ast.Constant and type(node.operand.value) in (int,float))
        x = node.operand.value * (-1 if type(node.op) is ast.USub else 1)
    else:
        check(type(node) is ast.Constant)
        x = node.value
    check(type(x) in (int,float,str,bool,type(None)))
    check(type(x) is not float or math.isfinite(x))
    return (type(x).__name__,x)


def parse(text):
    """Parse only a flat list of literal GUI proposals. Reject partial observations."""
    calls,fields = [],[]
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',SyntaxWarning)
            body = ast.parse(text).body
        for line in body:
            if type(line) is ast.Import:
                check(all(x.name in ('time','pyautogui') and x.asname is None for x in line.names))
                continue
            check(type(line) is ast.Expr and type(line.value) is ast.Call)
            c = line.value
            check(type(c.func) is ast.Attribute and type(c.func.value) is ast.Name)
            module,method = c.func.value.id,c.func.attr
            args = tuple(map(scalar,c.args))
            check(all(k.arg for k in c.keywords))
            kw = unique([(k.arg,scalar(k.value)) for k in c.keywords])
            if (module,method)==('time','sleep'):
                check(len(args)==1 and args[0][0] in ('int','float') and args[0][1]>=0 and not kw)
                continue
            check(module=='pyautogui' and method in GUI)
            if method in ('write','typewrite'):
                check(bool(args)!=('message' in kw))
                kind,x = args[0] if args else kw['message']
                check(kind=='str')
                fields.append(x)
            calls.append((method,args,tuple(sorted(kw.items()))))
    except (SyntaxError,TypeError,ValueError,RecursionError,OverflowError):
        return None,()
    return (tuple(calls) if calls else None),tuple(fields)


class Item(NamedTuple):
    uid: tuple
    source: str
    task: str
    raw: str
    action: tuple | None
    prefix: tuple | None
    fields: tuple
    prior: frozenset | None


def observations(doc):
    for key,v in sorted(doc.items()):
        check(key==v['trajectory_id'])
        task = normalize_text(v['instruction'])
        check(task)
        prefix,prior = (),frozenset()
        for ordinal,k in enumerate(sorted(v['steps'],key=int),1):
            step = v['steps'][k]
            check(int(k)==step['step_idx'])
            if int(k)!=ordinal:
                prefix = prior = None
            raw = step['agent_output']
            action,fields = parse(raw)
            yield Item((key,int(k)),v['metadata']['source'],task,raw,action,prefix,fields,prior)
            if action is None:
                prefix = prior = None
            elif prefix is not None:
                prefix += (action,)
                prior = prior.union(*(tokens(f) for f in fields))


def annotations(doc,allowed):
    result = {}
    for key,idx in allowed:
        y = doc[key]['steps'][str(idx)]['label']
        check(y is None or type(y) is bool)
        if y is not None:
            result[key,idx] = int(y)
    return result


def split(rows,source):
    test = [r for r in rows if r.source==source]
    held = {r.task for r in test}
    train = [r for r in rows if r.source!=source and r.task not in held]
    check(train and test)
    return train,test


def forecast(train,labels,test):
    check(set(labels)<={r.uid for r in train})
    check(not ({r.task for r in train}&{r.task for r in test}))
    lexicon = Dictionary(r.task for r in train)

    def measures(r):
        return lexicon.measure(r.task,r.fields,r.prior)

    known = [(r,labels[r.uid],measures(r)) for r in train if r.uid in labels]
    filters = {}
    for col,name in enumerate(Signals._fields):
        for unit in ('task','uid'):
            samples = ((getattr(r,unit),y,-s[col] if y else s[col])
                       for r,y,s in known if s[col] is not None)
            filters[name+'_'+unit] = (col,Envelope(2,samples))
    sizes = {k:list(map(len,v.sorted)) for k,(_,v) in filters.items()}
    predictions = {}
    for r in test:
        s = measures(r)
        masks = {k:v.binary(s[i]) for k,(i,v) in filters.items()}
        masks['constant'] = 1
        predictions[r.uid] = (s,masks)
    return predictions,sizes


def freeze(doc,rows):
    pins = {f.name:pin(f.read_bytes().replace(b'\r\n',b'\n')) for f in
            (Path(__file__),HERE/'capture210.py',HERE/'PLAN220.md',
             LAB/'phase_task_alignment.py',LAB/'phase_request_content.py')}
    outputs,folds = {},{}
    for source in sorted({r.source for r in rows}):
        train,test = split(rows,source)
        labels = annotations(doc,(r.uid for r in train))
        preds,sizes = forecast(train,labels,test)
        encoded = [(uid,[str(s) if s is not None else None for s in scores],d)
                   for uid,(scores,d) in sorted(preds.items())]
        folds[source] = dict(digest=pin(pack(encoded).encode()),calibration=sizes,
                             train=len(train),known=len(labels),test=len(test),
                             tasks=len({r.task for r in train}),held=len({r.task for r in test}))
        check(not outputs.keys()&preds.keys())
        outputs.update(preds)
    check(len(outputs)==len(rows))
    return dict(pins=pins,data=DATA,folds=folds),outputs


def load(path):
    raw = Path(path).read_bytes()
    check(pin(raw)==DATA)
    doc = json.loads(raw,object_pairs_hook=unique)
    rows = list(observations(doc))
    check(len(doc)==558 and len(rows)==3829 and len({r.source for r in rows})==5)
    seal,preds = freeze(doc,rows)
    return seal,preds,doc,rows


def verify_or_write(dest,obj,write):
    raw = (pack(obj)+'\n').encode()
    if write:
        with dest.open('xb') as f:
            f.write(raw)
    check(dest.read_bytes().replace(b'\r\n',b'\n')==raw)
    return pin(raw)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    seal,preds,_,rows = load(sys.argv[1])
    print(len(preds),sum(r.action is not None for r in rows),
          sum(bool(r.fields) for r in rows),verify_or_write(SEAL,seal,len(sys.argv)==3))
