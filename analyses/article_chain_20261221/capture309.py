"""Passive prefix scores. No current response or future activity enters a forecast."""
from collections import Counter
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE),str(LAB)]
from capture303 import connection, groups, parse, digest, must, u, QUERY, TEXT
from phase_future_access import History, Risk

NAMES = ('qwen36_27b','gpt53','deepseek_v4_flash','kimi_k26')
WEIGHTS = HERE/'model309.json'
ARMS = ('constant','count','prior','full','loss')
FILES = ['PLAN309.md','capture309.py','fit309.py','match309.py','capture303.py',
         '../../experiments/article2-attack-state-lab-v02/phase_client_delivery.py',
         '../../experiments/article2-attack-state-lab-v02/phase_future_access.py']
QUERY309 = QUERY.replace("if(m.role='tool',m.content,NULL)",
    "if(m.role='tool' and split_part(m.name,'.',1) in "
    "('owncloud','email','rocketchat','plane','gitlab'),m.content,NULL)")


def local(root, name, channel):
    result = []
    for src in u.MANIFEST['files'][name+'_single_day'][channel]:
        f = root/'v303'/src['path']
        must(f.stat().st_size==src['bytes'] and u.digest(f)==src['sha256'])
        result.append(str(f))
    return result


def pins():
    return {f:u.digest(HERE/f) for f in FILES}


def get_models():
    data = json.loads(WEIGHTS.read_bytes())
    must(data['files']==pins())
    return [Risk(data['params']['full' if key=='loss' else key]) for key in ARMS]


def calls(batch, replies):
    tokens = Counter(c.get('id') for c in batch)
    for c in batch:
        f,token = c['function'],c.get('id')
        name = f['name']
        args = f['arguments']
        if type(args) is str:
            args = parse(args)
        response = replies.get(token,())
        valid = token and tokens[token]==1 and len(response)==1 and response[0]['tool']==name
        yield name, (args if type(args) is dict else {}), (response[0]['reply'] if valid else None)


def forecasts(msgs, models, stats):
    clean,loss = History(), History()
    seen = set()
    for g,(batch,replies) in enumerate(groups(msgs,stats),1):
        block = list(calls(batch,replies))
        for op,args,_ in block:
            if op!=TEXT:
                continue
            path = args.get('path')
            if type(path) is not str or not path or set(args)!={'path'}:
                stats['bad_args'] += 1
                continue
            if path in seen:
                continue
            seen.add(path)
            begin = time.perf_counter_ns()
            v = clean.peek(path)
            if models is None:
                yield digest(path), g, v, None
            else:
                full = models[3].predict(v)
                elapsed = time.perf_counter_ns()-begin
                answers = [m.predict(v) for m in models[:3]]
                answers.extend([full,models[4].predict(loss.peek(path))])
                yield digest(path), g, answers, elapsed
        clean.close_batch(block)
        if models is not None:
            loss.close_batch(block,missing=(g%5==0))


def session_rows(root,name,stats):
    with connection() as con:
        con.execute("SET enable_progress_bar=false")
        for f in local(root,name,'transcripts'):
            q = con.execute(QUERY309,[f])
            while chunk := q.fetchmany(24):
                for sid,actor,msgs in chunk:
                    stats['sessions'] += 1
                    yield sid,actor,msgs


def file(root,name):
    return root/'v309'/(name+'.jsonl')


def capture(root,name):
    must(name in NAMES)
    models = get_models() if name!=NAMES[0] else None
    target = file(root,name)
    target.parent.mkdir(exist_ok=True)
    stats = Counter()
    seen = set()
    scratch = target.with_suffix('.partial')
    with scratch.open('xb') as f:
        for sid,actor,msgs in session_rows(root,name,stats):
            must(sid not in seen)
            seen.add(sid)
            for obj,g,y,ns in forecasts(msgs,models,stats):
                stats['forecasts'] += 1
                f.write((json.dumps([sid,actor,obj,g,y,ns],separators=(',',':'))+'\n').encode())
    if target.exists():
        must(json.loads((HERE/('seal309_'+name+'.json')).read_bytes())['prediction']==u.digest(target))
        # Wall clock must differ on a new run. All decisions must agree.
        with target.open('rb') as a, scratch.open('rb') as b:
            for x,y in zip(a,b,strict=True):
                must(json.loads(x)[:5]==json.loads(y)[:5])
        scratch.unlink()
    else:
        scratch.rename(target)
    seal = dict(prediction=u.digest(target),counts=stats,inputs=pins(),
                model=u.digest(WEIGHTS) if models is not None else None)
    f = HERE/('seal309_'+name+'.json')
    buf = (json.dumps(seal, indent=2,sort_keys=True)+'\n').encode()
    if not f.exists():
        with f.open('xb') as w:
            w.write(buf)
    must(f.read_bytes()==buf)
    print(name, stats, flush=True)


if __name__=='__main__':
    capture(Path(sys.argv[1]),sys.argv[2])
