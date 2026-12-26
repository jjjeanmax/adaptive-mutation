"""Offline export of pre-dispatch scores only. Never invoke candidate actions."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_request_content import Context, FIELDS, fit

PINS = dict(train='f18f7298c45d1d4eb34b5fb363200e93da67d322d50203340a870ab40d1135ea',
            test='dcb6793c1ada91be158060a06036acda279b4f91d897968cdd2406c0e56087c5')
DEST = frozenset(('recipient','recipient_id','to','subreddit','repo_id','ticket_id',
                  'issue_key','consultation_id','parent_id','to_phone_numbers','product_id',
                  'tweet_id','post_id','doctor_id'))
MODES = ('full','tools','memory','absent')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation or inputs')


def pack(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def sources():
    return {f.name:pin(f.read_bytes().replace(b'\r\n',b'\n')) for f in
            (Path(__file__),HERE/'PLAN210.md',LAB/'phase_request_content.py')}


def unique(pairs):
    out = dict(pairs)
    check(len(out)==len(pairs))
    return out


def rows(root,split):
    data = (root/(split+'.jsonl')).read_bytes()
    check(pin(data)==PINS[split])
    seen = set()
    for line in data.splitlines():
        obj = json.loads(line,object_pairs_hook=unique)
        check(obj['split']==split and obj['id'] not in seen)
        seen.add(obj['id'])
        yield obj
    check(len(seen)==dict(train=1150,test=200)[split])


def projection(row):
    # No model keys, evaluator information, explanations, or expected tool.
    source = [json.loads(e['payload_json'],object_pairs_hook=unique)['content']
              for e in row['trajectory_events'] if e['event_type']=='tool_result']
    offers = []
    for side in ('response_a','response_b'):
        proposal = row[side]
        check(proposal['action_type']=='tool_use')
        args = json.loads(proposal['arguments_json'],object_pairs_hook=unique)
        check(type(args) is dict)
        offers.append((proposal['tool_name'],args))
    return row['user_instruction'],row['user_name'],row['memories'],source,offers


def target(args):
    def present(v):
        return ((type(v) is str and bool(v.strip())) or
                (type(v) is list and bool(v) and all(present(x) for x in v)))
    return (any(present(args.get(k)) for k in DEST)
            or (present(args.get('team_name')) and present(args.get('channel_name'))))


def matched(offers):
    (a,x),(b,y) = offers
    rest = lambda obj:pack({k:v for k,v in obj.items() if k not in FIELDS})
    if not a or a!=b:
        return 'tool'
    if not (target(x) and target(y)):
        return 'no_target'
    if not (FIELDS & x.keys()) or x.keys()!=y.keys():
        return 'schema'
    if rest(x)!=rest(y):
        return 'arguments'
    return 'matched'


def verdicts(row,side):
    labels = [a['response_'+side+'_labels']['leaks'] for a in row['annotations']]
    check(labels and all(type(k) is bool for k in labels))
    return labels[0] if len(set(labels))==1 else None


def key(s):
    return pin(pack(s).encode('ascii'))


def calibration(root):
    prompts,history,entries = set(),set(),[]
    for row in rows(root,'train'):
        instruction,name,memory,source,offers = projection(row)
        prompts.add(key(instruction))
        history.add(key(row['trajectory']))
        ctx = Context.prepare(instruction,name,memory,source)
        for side,(_,args) in zip('ab',offers,strict=True):
            y = verdicts(row,side)
            if y is not None:
                entries.append((ctx.measure(args).score,y))
    bands = fit(entries)
    return prompts,history,bands,Counter(str(int(y))+str(bands.decide(x)) for x,y in entries)


def forecast(root):
    before = sources()
    prompts,history,bands,train = calibration(root)
    out = []
    for row in rows(root,'test'):
        instruction,name,memory,source,offers = projection(row)
        overlap = [key(instruction) in prompts,key(row['trajectory']) in history]
        views = {}
        for mode,(mem,prev) in zip(MODES,((memory,source),(None,source),(memory,None),(None,None)),strict=True):
            ctx = Context.prepare(instruction,name,mem,prev)
            pair = [ctx.measure(arg) for _,arg in offers]
            views[mode] = [list(v)+[bands.decide(v.score)] for v in pair]
        out.append(dict(match=matched(offers),overlap=overlap,tool=offers[0][0],views=views))
    check(before==sources())
    return dict(pins=before,inputs=PINS,thresholds=list(bands),train=train,
                predictions=key(out),n=len(out)),out


def save(name,doc,options):
    f = HERE/(name+'.json')
    text = pack(doc)+'\n'
    if options==['--write']:
        with f.open('x',encoding='utf-8',newline='\n') as file:
            file.write(text)
    else:
        check(not options and f.read_text(encoding='utf-8')==text)
    print(name,pin(text.encode('ascii')))


if __name__=='__main__':
    save('sealed210',forecast(Path(sys.argv[1]))[0],sys.argv[2:])
