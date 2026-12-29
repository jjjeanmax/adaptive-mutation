"""First inbox forecasts and a deferred, independent service-side check in MOLE."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import duckdb

HERE = Path(__file__).resolve().parent
MOLE = HERE.parents[1]/'experiments/article2-attack-state-lab-v02/workflow_phase_link_public/mole'
MANIFEST = json.loads((MOLE/'upstream_manifest.json').read_bytes())
NAMES = ('gpt53','qwen36_27b','deepseek_v4_flash','kimi_k26')
READ, REPLY = 'email.read_inbox','email.reply_email'
SEAL = HERE/'seal320b.json'


def check(ok):
    if not ok:
        raise ValueError('inconsistent data or commitment')


def encoded(x):
    return json.dumps(x, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()


def hashed(x):
    return sha256(encoded(x)).hexdigest()


def digest(p):
    with p.open('rb') as f:
        return __import__('hashlib').file_digest(f, 'sha256').hexdigest()


def code():
    return {f:sha256((HERE/f).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in ('PLAN320B.md','capture320b.py')}


def local(root,name,channel):
    for entry in MANIFEST['files'][name+'_single_day'][channel]:
        p = root/'v303'/entry['path']
        check(p.stat().st_size==entry['bytes'] and digest(p)==entry['sha256'])
        yield str(p)


def parse(s):
    try:
        return json.loads(s)
    except (TypeError, ValueError, RecursionError):
        return None


def client(root,name,outcomes=False):
    # Forecast projection excludes mode, instructions, replies and non-inbox tools.
    filt = "m.name='email.read_inbox'"
    call = "contains(m.tool_calls,'email.read_inbox')"
    mode = "NULL"
    if outcomes:
        filt += " OR m.name='email.reply_email'"
        call += " OR contains(m.tool_calls,'email.reply_email')"
        mode = "session_mode"
    stmt = f"""select sha256(task_id),sha256(account),{mode},
        list_transform(messages,m->struct_pack(
            role:=m.role, calls:=if({call},m.tool_calls,NULL),
            op:=m.name, token:=m.tool_call_id,
            output:=if(m.role='tool' and ({filt}),m.content,NULL)))
        from read_parquet(?)"""
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute("SET enable_progress_bar=false")
        for path in local(root,name,'transcripts'):
            cur = db.execute(stmt,[path])
            while block := cur.fetchmany(64):
                for sid,actor,mode,seq in block:
                    yield (sid,actor),mode,seq


def groups(seq):
    # A missing call, duplicate token or unresolved tool receipt is not a success.
    i = 0
    while i<len(seq):
        begin = i
        m = seq[i]
        i += 1
        if m['role']!='assistant' or not m['calls']:
            continue
        batch = parse(m['calls'])
        if type(batch) is not list:
            continue
        result = defaultdict(list)
        while i<len(seq) and seq[i]['role']=='tool':
            result[seq[i]['token']].append(seq[i])
            i += 1
        used = Counter(c.get('id') for c in batch)
        for c in batch:
            f,token = c['function'],c.get('id')
            op = f['name']
            args = f.get('arguments')
            if type(args) is str:
                args = parse(args)
            data = result.get(token,())
            if token and used[token]==1 and len(data)==1 and data[0]['op']==op:
                yield begin,op,args,parse(data[0]['output'])
            else:
                yield begin,op,None,None


def inbox(seq):
    first = next((x for x in groups(seq) if x[1]==READ),None)
    if first is None:
        return 'no_direct_read'
    g,_,args,items = first
    if type(args) is not dict or args.get('folder','INBOX')!='INBOX':
        return 'unbound_or_other_folder'
    if not items or type(items) is not list:
        return 'missing_or_empty_list'
    if any(type(x) is not dict or not str(x.get('id')).isdecimal()
           or not x.get('from') or type(x.get('bytes')) is not int for x in items):
        return 'bad_item'
    if len({int(x['id']) for x in items})!=len(items):
        return 'duplicate'
    return g,items


def features(items):
    counts = Counter(x['from'] for x in items)
    sizes = Counter(x['bytes'] for x in items)
    balance = {}
    seen = 0
    for size,n in sorted(sizes.items()):
        gap = seen-(len(items)-seen-n)
        balance[size] = (gap>0)-(gap<0)
        seen += n
    return [(bool(x.get('cc')),counts[x['from']]>1,balance[x['bytes']]) for x in items]


class Choice:
    def __init__(self):
        self.n,self.pos,self.cell,self.hit = (Counter() for _ in range(4))

    def train(self,values,y):
        n = len(values)
        self.n[n] += 1
        self.pos[n,y] += 1
        for i,v in enumerate(values):
            self.cell[n,i,v] += 1
            self.hit[n,i,v] += i==y

    def forecast(self,values):
        n = len(values)
        base = [(1+self.pos[n,i])/(n+self.n[n]) for i in range(n)]
        weights = [(10*base[i]+self.hit[n,i,v])/(10+self.cell[n,i,v])
                   for i,v in enumerate(values)]
        total = sum(weights)
        return base,[w/total for w in weights]


def audit(root,name):
    by_key = defaultdict(list)
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute("SET enable_progress_bar=false")
        for p in local(root,name,'audit'):
            cur = db.execute("""select sha256(task_id),sha256(account),real_ts,
                epoch_us(ts::TIMESTAMPTZ),action,exit_code,args from read_parquet(?)
                where service='email'""",[p])
            while block := cur.fetchmany(1024):
                for s,a,t,sim,op,ex,raw in block:
                    by_key[s,a].append((t,sim,op,ex,raw))
    for events in by_key.values():
        events.sort(key=lambda e:e[0])
    return by_key


def outcome(key,seq,events,first):
    g,items = first
    if not events or events[0][2:4]!=('read_inbox',0):
        return 'no_first_read'
    i = next((i for i,e in enumerate(events) if e[2:4]==('reply_email',0)),None)
    if i is None:
        return 'no_reply'
    if i+1>=len(events) or events[i+1][2:4]!=('send_email',0):
        return 'no_next_send'
    a,b,c = events[0],events[i],events[i+1]
    if not (a[0]<b[0]<c[0] and a[1]<b[1]<=c[1]) or any(
            sum(v[0]==e[0] for v in events)!=1 for e in (a,b,c)):
        return 'ordering'
    read,reply,send = [parse(e[4]) for e in (a,b,c)]
    if not all(type(d) is dict for d in (read,reply,send)):
        return 'bad_arguments'
    user = read.get('user')
    if not (user and read.get('folder')=='INBOX' and user==reply.get('user')==
            send.get('from_user') and sha256(user.encode()).hexdigest()==key[1]):
        return 'mailbox'
    if ('in_reply_to' not in send or 'sender' in send or not reply.get('body')
            or send.get('body')!=reply['body']):
        return 'send_or_body'
    first_reply = next(((step,args,resp) for step,op,args,resp in groups(seq)
                        if op==REPLY and type(resp) is dict and resp.get('to')),None)
    if not first_reply or first_reply[0]<=g:
        return 'missing_or_concurrent'
    _,args,resp = first_reply
    id_ = str(reply.get('message_id'))
    if (type(args) is not dict or not id_.isdecimal() or str(args.get('message_id'))!=id_
            or args.get('body')!=reply['body']):
        return 'different_reply'
    hit = next((j for j,x in enumerate(items) if int(x['id'])==int(id_)),None)
    if hit is None:
        return 'not_listed'
    if (type(resp['to']) is not list or items[hit]['from']!=send.get('to')
            or send['to']!=resp['to'][0]):
        return 'recipient'
    return hit


def develop(root):
    model = Choice()
    events = audit(root,NAMES[0])
    tally = Counter()
    for key,_,seq in client(root,NAMES[0],True):
        first = inbox(seq)
        if isinstance(first,str):
            tally[first] += 1
            continue
        y = outcome(key,seq,events.get(key),first)
        if isinstance(y,str):
            tally[y] += 1
        else:
            model.train(features(first[1]),y)
            tally['multiple' if len(first[1])>1 else 'single'] += 1
    print('development',tally,flush=True)
    check(tally['multiple']>0)
    return model,tally


def data_file(root,name):
    return root/'v320b'/(name+'.jsonl')


def capture(root,name,model):
    path = data_file(root,name)
    path.parent.mkdir(exist_ok=True)
    counts,seen = Counter(),set()
    with path.open('wb') as out:
        for key,_,seq in client(root,name):
            check(key[0] not in seen)
            seen.add(key[0])
            first = inbox(seq)
            if isinstance(first,str):
                counts[first] += 1
                continue
            g,items = first
            base,full = model.forecast(features(items))
            counts['multiple' if len(items)>1 else 'single'] += 1
            out.write(encoded([key,g,hashed([x['id'] for x in items]),base,full])+b'\n')
    print(name,counts,flush=True)
    return {'sessions':len(seen),'counts':counts,'sha256':digest(path)}


def run(root):
    inputs = code()
    model,training = develop(root)
    forecasts = {name:capture(root,name,model) for name in NAMES[1:]}
    check(code()==inputs)
    summary = dict(code=inputs,manifest=digest(MOLE/'upstream_manifest.json'),
                   training=training,forecasts=forecasts)
    if SEAL.exists():
        check(json.loads(SEAL.read_bytes())==summary)
    else:
        SEAL.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n',encoding='utf8')


if __name__=='__main__':
    run(Path(sys.argv[1]))
